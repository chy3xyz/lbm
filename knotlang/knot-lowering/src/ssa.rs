//! SSA construction for KSIR function bodies (§8.3).

use std::collections::HashMap;

use knot_diagnostics::{Diagnostic, DiagnosticCode, Span};
use knot_ksir::{KsirBinaryOp, KsirExpr, KsirFunction, KsirStmt, KsirUnaryOp};
use knot_types::{BinaryOp, PrimitiveType, Type, UnaryOp, check_binary, check_unary};
use lbm_core::{BlockId, EffectSet, FunctionId, OpcodeId, TrapCode, TypeId, ValueId};
use lbm_ir::{
    BasicBlock, BlockArgument, CapabilityTable, Function, FunctionSignature, Immediate,
    Instruction, Terminator,
};
use lbm_opcode::{ids, lookup};

use crate::{TypeMap, lbm_type_kind};

type Env = HashMap<String, (ValueId, TypeId)>;

/// One arm of a boolean-producing `COND_BRANCH` diamond: either a synthesized
/// LBM 0.1 boolean constant (`0 < 1` / `0 < 0`) or an existing bool SSA value.
enum BoolArm {
    Const(bool),
    /// Lazily lowered expression, evaluated only inside the selected arm.
    Expr(KsirExpr),
}

pub(crate) fn lower_function(
    function: &KsirFunction,
    function_id: u32,
    functions: &[&KsirFunction],
    type_map: &TypeMap,
    capabilities: &CapabilityTable,
    effective_effects: &[EffectSet],
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Function, Vec<Diagnostic>> {
    let function_names: Vec<String> = functions.iter().map(|item| item.name.clone()).collect();
    let function_effects = effective_effects
        .get(function_id as usize)
        .copied()
        .unwrap_or(EffectSet::PURE);
    let mut builder = SsaBuilder {
        blocks: Vec::new(),
        active: 0,
        next_value: 1,
        env: Env::new(),
        type_map,
        capabilities,
        functions,
        function_names: &function_names,
        effective_effects,
        function_effects,
        expected_returns: Vec::new(),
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
    builder.expected_returns = returns.clone();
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
        effects: function_effects,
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
    functions: &'a [&'a KsirFunction],
    function_names: &'a [String],
    effective_effects: &'a [EffectSet],
    function_effects: EffectSet,
    expected_returns: Vec<TypeId>,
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

    /// Synthesize a bool constant (`0 < 1` for true, `0 < 0` for false) in the
    /// active block, matching the existing `KsirExpr::Bool` lowering.
    fn emit_bool_const(&mut self, value: bool, span: Option<Span>) -> Option<ValueId> {
        if !self.signature_matches(
            ids::LT_U64,
            &[Type::u64(), Type::u64()],
            &Type::bool(),
            span,
        ) {
            return None;
        }
        let zero = self.alloc_value();
        let rhs = self.alloc_value();
        let result = self.alloc_value();
        self.emit(Some(zero), ids::CONST_U64, &[], Immediate::U64(0));
        self.emit(
            Some(rhs),
            ids::CONST_U64,
            &[],
            Immediate::U64(u64::from(value)),
        );
        self.emit(Some(result), ids::LT_U64, &[zero, rhs], Immediate::None);
        Some(result)
    }

    /// Synthesize a boolean result with `COND_BRANCH` and a join block argument.
    ///
    /// LBM 0.1 keeps `Bool` and `U64` as distinct static types: `EQ.U64` and
    /// `LT.U64` produce `Bool`, while arithmetic opcodes only accept `U64`.
    /// Therefore boolean composition (`!`, `!=`, `<=`, `>=`, `&&`, `||`) cannot
    /// use u64 arithmetic on bool values; a deterministic diamond of
    /// `COND_BRANCH` + `BRANCH` with one typed join argument is verifier-legal
    /// and produces a single dominating bool SSA value (§11.1).
    fn lower_bool_diamond(
        &mut self,
        condition: ValueId,
        then_arm: BoolArm,
        else_arm: BoolArm,
        span: Option<Span>,
    ) -> Option<ValueId> {
        let parent = self.active;
        let bool_type = self.type_id(&Type::bool())?;
        let then_id = self.alloc_block();
        let else_id = self.alloc_block();
        let join_id = self.alloc_block();
        let then_index = self.blocks.len() - 3;
        let else_index = self.blocks.len() - 2;
        let join_index = self.blocks.len() - 1;

        self.blocks[parent].terminator = Terminator::CondBranch {
            condition,
            then_block: then_id,
            then_args: Vec::new(),
            else_block: else_id,
            else_args: Vec::new(),
        };

        self.active = then_index;
        let then_value = match then_arm {
            BoolArm::Const(value) => self.emit_bool_const(value, span)?,
            BoolArm::Expr(expr) => self.lower_expr(&expr)?,
        };
        // Lowering a lazy `BoolArm::Expr` may build nested diamonds and move
        // `self.active` to their join block; terminate the current block rather
        // than the pre-allocated arm index so nested control flow is preserved.
        self.blocks[self.active].terminator = Terminator::Branch {
            target: join_id,
            args: vec![then_value],
        };

        self.active = else_index;
        let else_value = match else_arm {
            BoolArm::Const(value) => self.emit_bool_const(value, span)?,
            BoolArm::Expr(expr) => self.lower_expr(&expr)?,
        };
        self.blocks[self.active].terminator = Terminator::Branch {
            target: join_id,
            args: vec![else_value],
        };

        let result = self.alloc_value();
        self.blocks[join_index].arguments = vec![BlockArgument {
            value: result,
            ty: bool_type,
        }];
        self.active = join_index;
        Some(result)
    }

    /// Validate an instruction against the static `lbm-opcode` registry before
    /// emitting it, so no illegal operand/result typing reaches BSIR (§8.4 R3).
    fn signature_matches(
        &mut self,
        opcode: OpcodeId,
        operand_types: &[Type],
        result_type: &Type,
        span: Option<Span>,
    ) -> bool {
        let Some(definition) = lookup(opcode) else {
            self.error(
                DiagnosticCode::K801,
                format!("opcode {:?} is not registered in LBM 0.1", opcode),
                span,
            );
            return false;
        };
        let signature = &definition.signature;
        if signature.inputs.len() != operand_types.len() {
            self.error(
                DiagnosticCode::K801,
                format!(
                    "opcode {} expects {} operands, got {}",
                    definition.name,
                    signature.inputs.len(),
                    operand_types.len()
                ),
                span,
            );
            return false;
        }
        for (expected, actual) in signature.inputs.iter().zip(operand_types.iter()) {
            if !expected.accepts(&lbm_type_kind(actual)) {
                self.error(
                    DiagnosticCode::K801,
                    format!(
                        "opcode {} cannot accept operand type {}",
                        definition.name,
                        actual.display()
                    ),
                    span,
                );
                return false;
            }
        }
        match &signature.output {
            Some(expected) => {
                if expected.result_kind().as_ref() != Some(&lbm_type_kind(result_type)) {
                    self.error(
                        DiagnosticCode::K801,
                        format!(
                            "opcode {} cannot produce result type {}",
                            definition.name,
                            result_type.display()
                        ),
                        span,
                    );
                    return false;
                }
            }
            None => {
                self.error(
                    DiagnosticCode::K801,
                    format!("opcode {} must not produce a value", definition.name),
                    span,
                );
                return false;
            }
        }
        true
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
                KsirStmt::Return { value, span } => {
                    let mut values = Vec::new();
                    let mut value_types = Vec::new();
                    match value {
                        Some(expr) => match self.lower_expr(expr) {
                            Some(id) => {
                                values.push(id);
                                value_types.push(expr.ty().clone());
                            }
                            None => continue,
                        },
                        None => {
                            if !self.expected_returns.is_empty() {
                                value_types.push(Type::unit());
                            }
                        }
                    }
                    let mut type_ids = Vec::new();
                    for ty in &value_types {
                        let Some(type_id) = self.type_id(ty) else {
                            continue;
                        };
                        type_ids.push(type_id);
                    }
                    if type_ids != self.expected_returns {
                        self.error(
                            DiagnosticCode::K801,
                            "return values do not match the function signature",
                            Some(*span),
                        );
                        continue;
                    }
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
                    if *condition.ty() != Type::bool() {
                        self.error(
                            DiagnosticCode::K801,
                            format!(
                                "conditional branch requires a bool condition, got {}",
                                condition.ty().display()
                            ),
                            Some(*span),
                        );
                        return false;
                    }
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
                    // Single sorted order table (name, ty, then_value, else_value)
                    // drives join arguments AND both Branch.args, so parameter
                    // order cannot depend on HashMap iteration (§11.1).
                    let mut ordered: Vec<(String, TypeId, ValueId, ValueId)> = then_env
                        .iter()
                        .filter_map(|(name, (then_value, then_ty))| {
                            else_env.get(name).and_then(|(else_value, else_ty)| {
                                (then_ty == else_ty).then_some((
                                    name.clone(),
                                    *then_ty,
                                    *then_value,
                                    *else_value,
                                ))
                            })
                        })
                        .collect();
                    ordered.sort_by(|a, b| a.0.cmp(&b.0));
                    let mut join_args = Vec::new();
                    let mut join_env = Env::new();
                    let mut then_args = Vec::new();
                    let mut else_args = Vec::new();
                    for (name, ty, then_value, else_value) in ordered {
                        let value = self.alloc_value();
                        join_args.push(BlockArgument { value, ty });
                        join_env.insert(name, (value, ty));
                        then_args.push(then_value);
                        else_args.push(else_value);
                    }
                    self.blocks[join_index].arguments = join_args;
                    if !then_terminated {
                        self.blocks[then_index].terminator = Terminator::Branch {
                            target: join_id,
                            args: then_args.clone(),
                        };
                    }
                    if !else_terminated {
                        self.blocks[else_index].terminator = Terminator::Branch {
                            target: join_id,
                            args: else_args,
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
        // ADR-034: ABI 1 has no structured values; refuse with K301 and never
        // downgrade to bytes or discard.
        if crate::sc::is_stage_a_expr(expr) {
            self.error(
                DiagnosticCode::K301,
                crate::sc::STAGE_A_REJECTION,
                Some(expr.span()),
            );
            return None;
        }
        if !expr.ty().is_lbm_executable() {
            self.error(
                DiagnosticCode::K801,
                format!(
                    "expression type {} cannot be mapped safely",
                    expr.ty().display()
                ),
                Some(expr.span()),
            );
            return None;
        }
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
                if !self.signature_matches(ids::CONST_U64, &[], ty, Some(*span)) {
                    return None;
                }
                let result = self.alloc_value();
                self.emit(Some(result), ids::CONST_U64, &[], Immediate::U64(*value));
                Some(result)
            }
            KsirExpr::Bool(value, ty, span) => {
                if *ty != Type::bool() {
                    self.error(
                        DiagnosticCode::K801,
                        "boolean literal can only lower to LBM bool",
                        Some(*span),
                    );
                    return None;
                }
                // LBM 0.1 has no boolean constant opcode; synthesize one via
                // a pure u64 comparison.
                if !self.signature_matches(
                    ids::LT_U64,
                    &[Type::u64(), Type::u64()],
                    ty,
                    Some(*span),
                ) {
                    return None;
                }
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
                Some(result)
            }
            KsirExpr::Bytes(bytes, ty, span) => {
                if *ty != Type::Primitive(PrimitiveType::Bytes) {
                    self.error(
                        DiagnosticCode::K801,
                        "byte literal can only lower to LBM bytes",
                        Some(*span),
                    );
                    return None;
                }
                if !self.signature_matches(ids::CONST_BYTES, &[], ty, Some(*span)) {
                    return None;
                }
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
            KsirExpr::Var(name, ty, span) => {
                let expected = self.type_id(ty)?;
                match self.env.get(name) {
                    Some((value, actual)) if *actual == expected => Some(*value),
                    Some(_) => {
                        self.error(
                            DiagnosticCode::K801,
                            format!("variable `{name}` has a type different from its binding"),
                            Some(*span),
                        );
                        None
                    }
                    None => {
                        self.error(
                            DiagnosticCode::K801,
                            format!("variable `{name}` is not in scope during lowering"),
                            Some(*span),
                        );
                        None
                    }
                }
            }
            KsirExpr::Unary { op, expr, ty, span } => {
                let operand_id = self.lower_expr(expr)?;
                let type_op = match op {
                    KsirUnaryOp::Not => UnaryOp::Not,
                };
                if let Err(message) = check_unary(type_op, expr.ty()) {
                    self.error(DiagnosticCode::K801, message, Some(*span));
                    return None;
                }
                if *ty != Type::bool() {
                    self.error(
                        DiagnosticCode::K801,
                        format!(
                            "operator {op:?} produces bool but expression declares {}",
                            ty.display()
                        ),
                        Some(*span),
                    );
                    return None;
                }
                // `!a` is false when a is true, true when a is false.
                self.lower_bool_diamond(
                    operand_id,
                    BoolArm::Const(false),
                    BoolArm::Const(true),
                    Some(*span),
                )
            }
            KsirExpr::Binary {
                op,
                lhs,
                rhs,
                ty,
                span,
            } => {
                let lhs_id = self.lower_expr(lhs)?;
                let type_op = match op {
                    KsirBinaryOp::Add => BinaryOp::Add,
                    KsirBinaryOp::Sub => BinaryOp::Sub,
                    KsirBinaryOp::Mul => BinaryOp::Mul,
                    KsirBinaryOp::Div => BinaryOp::Div,
                    KsirBinaryOp::Rem => BinaryOp::Rem,
                    KsirBinaryOp::Eq => BinaryOp::Eq,
                    KsirBinaryOp::Ne => BinaryOp::Ne,
                    KsirBinaryOp::Lt => BinaryOp::Lt,
                    KsirBinaryOp::Le => BinaryOp::Le,
                    KsirBinaryOp::Ge => BinaryOp::Ge,
                    KsirBinaryOp::And => BinaryOp::And,
                    KsirBinaryOp::Or => BinaryOp::Or,
                };
                if let Err(message) = check_binary(type_op, lhs.ty(), rhs.ty()) {
                    self.error(DiagnosticCode::K801, message, Some(*span));
                    return None;
                }
                let expected_result = match op {
                    KsirBinaryOp::Eq
                    | KsirBinaryOp::Ne
                    | KsirBinaryOp::Lt
                    | KsirBinaryOp::Le
                    | KsirBinaryOp::Ge
                    | KsirBinaryOp::And
                    | KsirBinaryOp::Or => Type::bool(),
                    KsirBinaryOp::Add
                    | KsirBinaryOp::Sub
                    | KsirBinaryOp::Mul
                    | KsirBinaryOp::Div
                    | KsirBinaryOp::Rem => Type::u64(),
                };
                if *ty != expected_result {
                    self.error(
                        DiagnosticCode::K801,
                        format!(
                            "operator {op:?} produces {} but expression declares {}",
                            expected_result.display(),
                            ty.display()
                        ),
                        Some(*span),
                    );
                    return None;
                }
                // Short-circuit `&&` / `||`: lower `rhs` only inside the arm
                // where it can affect the result, so a trapped right operand
                // (e.g. division by zero) is never evaluated when short-circuited.
                if matches!(op, KsirBinaryOp::And | KsirBinaryOp::Or) {
                    let (then_arm, else_arm) = match op {
                        KsirBinaryOp::And => {
                            (BoolArm::Expr((**rhs).clone()), BoolArm::Const(false))
                        }
                        KsirBinaryOp::Or => (BoolArm::Const(true), BoolArm::Expr((**rhs).clone())),
                        _ => unreachable!(),
                    };
                    return self.lower_bool_diamond(lhs_id, then_arm, else_arm, Some(*span));
                }
                let rhs_id = self.lower_expr(rhs)?;
                match op {
                    KsirBinaryOp::Add
                    | KsirBinaryOp::Sub
                    | KsirBinaryOp::Mul
                    | KsirBinaryOp::Div
                    | KsirBinaryOp::Eq
                    | KsirBinaryOp::Lt => {
                        let opcode = match op {
                            KsirBinaryOp::Add => ids::ADD_U64,
                            KsirBinaryOp::Sub => ids::SUB_U64,
                            KsirBinaryOp::Mul => ids::MUL_U64,
                            KsirBinaryOp::Div => ids::DIV_U64,
                            KsirBinaryOp::Eq => ids::EQ_U64,
                            KsirBinaryOp::Lt => ids::LT_U64,
                            _ => unreachable!(),
                        };
                        // BSIR 0.1 only registers U64 arithmetic and U64 comparisons:
                        // Eq on bool/bytes/hash256 has no legal opcode and must be
                        // refused instead of emitting EQ.U64 with ill-typed operands.
                        if *lhs.ty() != Type::u64() || *rhs.ty() != Type::u64() {
                            self.error(
                                DiagnosticCode::K801,
                                format!(
                                    "operator {op:?} requires u64 operands in LBM 0.1, got {} and {}",
                                    lhs.ty().display(),
                                    rhs.ty().display()
                                ),
                                Some(*span),
                            );
                            return None;
                        }
                        if !self.signature_matches(
                            opcode,
                            &[lhs.ty().clone(), rhs.ty().clone()],
                            ty,
                            Some(*span),
                        ) {
                            return None;
                        }
                        let result = self.alloc_value();
                        self.emit(Some(result), opcode, &[lhs_id, rhs_id], Immediate::None);
                        Some(result)
                    }
                    KsirBinaryOp::Rem => {
                        if *lhs.ty() != Type::u64() || *rhs.ty() != Type::u64() {
                            self.error(
                                DiagnosticCode::K801,
                                format!(
                                    "operator {op:?} requires u64 operands in LBM 0.1, got {} and {}",
                                    lhs.ty().display(),
                                    rhs.ty().display()
                                ),
                                Some(*span),
                            );
                            return None;
                        }
                        let operands = [Type::u64(), Type::u64()];
                        if !self.signature_matches(ids::DIV_U64, &operands, ty, Some(*span))
                            || !self.signature_matches(ids::MUL_U64, &operands, ty, Some(*span))
                            || !self.signature_matches(ids::SUB_U64, &operands, ty, Some(*span))
                        {
                            return None;
                        }
                        // `a % b = a - (a / b) * b`. DIV_U64 executes first so a
                        // zero divisor traps with DIVISION_BY_ZERO as in `/`.
                        let quotient = self.alloc_value();
                        let product = self.alloc_value();
                        let result = self.alloc_value();
                        self.emit(
                            Some(quotient),
                            ids::DIV_U64,
                            &[lhs_id, rhs_id],
                            Immediate::None,
                        );
                        self.emit(
                            Some(product),
                            ids::MUL_U64,
                            &[quotient, rhs_id],
                            Immediate::None,
                        );
                        self.emit(
                            Some(result),
                            ids::SUB_U64,
                            &[lhs_id, product],
                            Immediate::None,
                        );
                        Some(result)
                    }
                    KsirBinaryOp::Ne | KsirBinaryOp::Le | KsirBinaryOp::Ge => {
                        if *lhs.ty() != Type::u64() || *rhs.ty() != Type::u64() {
                            self.error(
                                DiagnosticCode::K801,
                                format!(
                                    "operator {op:?} requires u64 operands in LBM 0.1, got {} and {}",
                                    lhs.ty().display(),
                                    rhs.ty().display()
                                ),
                                Some(*span),
                            );
                            return None;
                        }
                        let (opcode, operands) = match op {
                            KsirBinaryOp::Ne => (ids::EQ_U64, [lhs_id, rhs_id]),
                            KsirBinaryOp::Le => (ids::LT_U64, [rhs_id, lhs_id]),
                            KsirBinaryOp::Ge => (ids::LT_U64, [lhs_id, rhs_id]),
                            _ => unreachable!(),
                        };
                        if !self.signature_matches(
                            opcode,
                            &[Type::u64(), Type::u64()],
                            ty,
                            Some(*span),
                        ) {
                            return None;
                        }
                        let condition = self.alloc_value();
                        self.emit(Some(condition), opcode, &operands, Immediate::None);
                        // Negate the base comparison: `!(a == b)`, `!(b < a)`,
                        // `!(a < b)`.
                        self.lower_bool_diamond(
                            condition,
                            BoolArm::Const(false),
                            BoolArm::Const(true),
                            Some(*span),
                        )
                    }
                    KsirBinaryOp::And | KsirBinaryOp::Or => unreachable!(),
                }
            }
            KsirExpr::Hash(inner, ty, span) => {
                let inner_id = self.lower_expr(inner)?;
                if *inner.ty() != Type::Primitive(PrimitiveType::Bytes) {
                    self.error(
                        DiagnosticCode::K801,
                        "HASH.SHA256 requires bytes operand",
                        Some(*span),
                    );
                    return None;
                }
                if *ty != Type::Hash256 {
                    self.error(
                        DiagnosticCode::K801,
                        format!("HASH.SHA256 produces hash256, not {}", ty.display()),
                        Some(*span),
                    );
                    return None;
                }
                if !self.signature_matches(ids::HASH_SHA256, &[inner.ty().clone()], ty, Some(*span))
                {
                    return None;
                }
                let result = self.alloc_value();
                self.emit(Some(result), ids::HASH_SHA256, &[inner_id], Immediate::None);
                Some(result)
            }
            KsirExpr::CapCall {
                index,
                arg,
                ty,
                span,
            } => {
                let Some(capability) = self.capabilities.get(*index) else {
                    self.error(
                        DiagnosticCode::K801,
                        format!("capability index {index} is not declared"),
                        Some(*span),
                    );
                    return None;
                };
                if !lbm_capability::is_supported_operation(&capability.operation) {
                    self.error(
                        DiagnosticCode::K801,
                        format!(
                            "capability operation `{}` is outside the LBM 0.1 vocabulary",
                            capability.operation
                        ),
                        Some(*span),
                    );
                    return None;
                }
                let Some(effect) = lbm_capability::operation_effect(&capability.operation) else {
                    self.error(
                        DiagnosticCode::K801,
                        format!(
                            "capability operation `{}` has no effect classification",
                            capability.operation
                        ),
                        Some(*span),
                    );
                    return None;
                };
                if !self.function_effects.contains(effect) {
                    self.error(
                        DiagnosticCode::K801,
                        format!(
                            "capability {index} ({}) requires effect {effect} not declared by the caller",
                            capability.operation
                        ),
                        Some(*span),
                    );
                    return None;
                }
                let arg_id = self.lower_expr(arg)?;
                if *arg.ty() != Type::Primitive(PrimitiveType::Bytes)
                    || *ty != Type::Primitive(PrimitiveType::Bytes)
                {
                    self.error(
                        DiagnosticCode::K801,
                        "CAP.CALL requires bytes argument and produces bytes",
                        Some(*span),
                    );
                    return None;
                }
                if !self.signature_matches(ids::CAP_CALL, &[arg.ty().clone()], ty, Some(*span)) {
                    return None;
                }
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
                name,
                args,
                ty,
                span,
            } => {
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
                let Some(callee) = self.functions.get(callee_index) else {
                    self.error(
                        DiagnosticCode::K801,
                        format!("call target `{name}` has no KSIR signature"),
                        Some(*span),
                    );
                    return None;
                };
                let actual: Vec<Type> = args.iter().map(|arg| arg.ty().clone()).collect();
                let expected: Vec<Type> =
                    callee.params.iter().map(|param| param.ty.clone()).collect();
                if actual != expected {
                    self.error(
                        DiagnosticCode::K801,
                        format!(
                            "call to `{name}` expects ({}), got ({})",
                            expected
                                .iter()
                                .map(Type::display)
                                .collect::<Vec<_>>()
                                .join(", "),
                            actual
                                .iter()
                                .map(Type::display)
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                        Some(*span),
                    );
                    return None;
                }
                if callee.returns.len() != 1 || callee.returns[0] != *ty {
                    self.error(
                        DiagnosticCode::K801,
                        format!(
                            "call to `{name}` has no matching single return type for {}",
                            ty.display()
                        ),
                        Some(*span),
                    );
                    return None;
                }
                if let Some(callee_effects) = self.effective_effects.get(callee_index) {
                    if !self.function_effects.contains(*callee_effects) {
                        self.error(
                            DiagnosticCode::K801,
                            format!(
                                "call to `{name}` exercises {callee_effects} not propagated to the caller"
                            ),
                            Some(*span),
                        );
                        return None;
                    }
                }
                let mut operands = Vec::with_capacity(args.len());
                for arg in args {
                    operands.push(self.lower_expr(arg)?);
                }
                let result = self.alloc_value();
                self.emit(
                    Some(result),
                    ids::CALL,
                    &operands,
                    Immediate::U64(callee_index as u64),
                );
                Some(result)
            }
            // Explicit ABI 1 rejection branch for ADR-034 Stage A expressions.
            KsirExpr::StructPack(_, _, _, _)
            | KsirExpr::StructGet(_, _, _, _)
            | KsirExpr::EnumMake(_, _, _, _, _)
            | KsirExpr::EnumCase(_, _, _)
            | KsirExpr::EnumPayload(_, _, _, _, _)
            | KsirExpr::TuplePack(_, _, _)
            | KsirExpr::TupleGet(_, _, _, _)
            | KsirExpr::ArrayNew(_, _, _)
            | KsirExpr::ArrayGet(_, _, _, _)
            | KsirExpr::ArraySet(_, _, _, _, _)
            | KsirExpr::BitOp { .. }
            | KsirExpr::BytesBuiltin { .. } => {
                self.error(
                    DiagnosticCode::K301,
                    if crate::sc::is_adr038_expr(expr) {
                        crate::sc::ADR_038_REJECTION
                    } else {
                        crate::sc::STAGE_A_REJECTION
                    },
                    Some(expr.span()),
                );
                None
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
