//! Type checking and AST-to-KSIR expression/statement construction.
//!
//! ABI 2 (ADR-034 Stage A) adds structured values to the checked expression
//! grammar while leaving ABI 1 diagnostics and KSIR byte-for-byte unchanged.

use std::collections::HashMap;

use knot_ast::{BinOp, CapabilityRef, Expr, Stmt, TypeExpr};
use knot_diagnostics::{Diagnostic, DiagnosticCode, Span};
use knot_ksir::{CapabilitySpec, KsirBinaryOp, KsirExpr, KsirParam, KsirStmt};
use knot_types::{
    EnumType, PrimitiveType, STAGE_A_MAX_ARRAY_LEN, Type, check_binary, check_unary,
    types_compatible,
};

use crate::{binary_op, resolve_type_expr_with, unary_op};

/// Maximum recursion depth for expression checking (matches parser `MAX_DEPTH`).
const MAX_SEMA_DEPTH: usize = 64;
/// Required diagnostic pointer for deferred Stage A constructs (ADR-034 D7).
const ADR_034_HINT: &str = "ADR-034: Stage A structured values require `--target lbm02-sc` (ABI 2)";

/// Function-level type checker emitting typed KSIR statements.
pub(crate) struct FunctionChecker<'a> {
    signatures: &'a HashMap<String, (Vec<Type>, Vec<Type>)>,
    declared: &'a HashMap<String, Type>,
    capabilities: &'a [CapabilitySpec],
    module_effects: u64,
    target_abi: u16,
    diagnostics: &'a mut Vec<Diagnostic>,
    scopes: Vec<HashMap<String, Type>>,
    depth: usize,
    /// Union of effect bits exercised by the function body.
    pub effects: u64,
}

impl<'a> FunctionChecker<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        signatures: &'a HashMap<String, (Vec<Type>, Vec<Type>)>,
        declared: &'a HashMap<String, Type>,
        capabilities: &'a [CapabilitySpec],
        module_effects: u64,
        target_abi: u16,
        diagnostics: &'a mut Vec<Diagnostic>,
    ) -> Self {
        Self {
            signatures,
            declared,
            capabilities,
            module_effects,
            target_abi,
            diagnostics,
            scopes: Vec::new(),
            depth: 0,
            effects: 0,
        }
    }

    pub fn check_body(
        &mut self,
        params: &[KsirParam],
        body: &[Stmt],
        expected_returns: &[Type],
        span: Span,
    ) -> Vec<KsirStmt> {
        let mut scope = HashMap::new();
        for param in params {
            scope.insert(param.name.clone(), param.ty.clone());
        }
        self.scopes.push(scope);
        let checked = self.check_stmts(body, expected_returns);
        self.scopes.pop();
        if !all_paths_return(&checked) {
            self.error(
                DiagnosticCode::K301,
                "function must return on every control-flow path",
                Some(span),
            );
        }
        checked
    }

    fn check_stmts(&mut self, body: &[Stmt], expected_returns: &[Type]) -> Vec<KsirStmt> {
        let mut checked = Vec::new();
        for stmt in body {
            if let Some(item) = self.check_stmt(stmt, expected_returns) {
                checked.push(item);
            }
        }
        checked
    }

    fn check_stmt(&mut self, stmt: &Stmt, expected_returns: &[Type]) -> Option<KsirStmt> {
        match stmt {
            Stmt::Let {
                name,
                ty,
                value,
                span,
            } => {
                let expression = self.check_expr(value);
                let inferred = expression.ty().clone();
                let declared = ty.as_ref().and_then(|expr| self.resolve_local_type(expr));
                let final_ty = match declared {
                    Some(declared) => {
                        if !types_compatible(&declared, &inferred) {
                            self.error(
                                DiagnosticCode::K301,
                                format!(
                                    "variable `{}` declared as {} but initialized with {}",
                                    name.text,
                                    declared.display(),
                                    inferred.display()
                                ),
                                Some(*span),
                            );
                        }
                        declared
                    }
                    None => inferred,
                };
                if !self.is_executable(&final_ty) {
                    self.error(
                        DiagnosticCode::K301,
                        format!(
                            "variable `{}` has non-executable type {}",
                            name.text,
                            final_ty.display()
                        ),
                        Some(*span),
                    );
                }
                if let Some(scope) = self.scopes.last_mut() {
                    scope.insert(name.text.clone(), final_ty.clone());
                }
                Some(KsirStmt::Let {
                    name: name.text.clone(),
                    ty: final_ty,
                    value: expression,
                    span: *span,
                })
            }
            Stmt::Return { value, span } => {
                let checked_value = value.as_ref().map(|expr| self.check_expr(expr));
                let actual = checked_value
                    .as_ref()
                    .map(|expr| vec![expr.ty().clone()])
                    .unwrap_or_else(|| vec![Type::unit()]);
                let expected: Vec<Type> = if expected_returns.is_empty() {
                    vec![Type::unit()]
                } else {
                    expected_returns.to_vec()
                };
                let compatible = actual.len() == expected.len()
                    && actual
                        .iter()
                        .zip(expected.iter())
                        .all(|(a, b)| types_compatible(b, a));
                if !compatible {
                    self.error(
                        DiagnosticCode::K301,
                        format!(
                            "return type mismatch: expected {}, got {}",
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
                }
                Some(KsirStmt::Return {
                    value: checked_value,
                    span: *span,
                })
            }
            Stmt::If {
                condition,
                then_body,
                else_body,
                span,
            } => {
                let checked_condition = self.check_expr(condition);
                if *checked_condition.ty() != Type::bool() {
                    self.error(
                        DiagnosticCode::K301,
                        format!(
                            "`if` condition must be bool, got {}",
                            checked_condition.ty().display()
                        ),
                        Some(condition.span()),
                    );
                }
                self.scopes.push(HashMap::new());
                let then_checked = self.check_stmts(then_body, expected_returns);
                self.scopes.pop();
                self.scopes.push(HashMap::new());
                let else_checked = self.check_stmts(else_body, expected_returns);
                self.scopes.pop();
                Some(KsirStmt::If {
                    condition: checked_condition,
                    then_body: then_checked,
                    else_body: else_checked,
                    span: *span,
                })
            }
        }
    }

    fn is_executable(&self, ty: &Type) -> bool {
        if self.target_abi == 2 {
            ty.is_stage_a_executable()
        } else {
            ty.is_lbm_executable()
        }
    }

    fn resolve_local_type(&mut self, expr: &TypeExpr) -> Option<Type> {
        if self.target_abi == 2 {
            // Parser preserves the exact structured type expression so that
            // declared types inside composites (`[Receipt; 2]`, `Option<Point>`)
            // resolve against the same declaration table as parameters.
            let type_expr = expr.structured.clone().unwrap_or_else(|| {
                let canonical = knot_ast::StructuredType::Base(expr.name.clone());
                knot_ast::TypeExpression {
                    kind: canonical,
                    span: expr.span,
                }
            });
            return resolve_type_expr_with(
                &type_expr,
                self.declared,
                self.target_abi,
                self.diagnostics,
            );
        }
        match Type::parse_name(&expr.name) {
            Some(ty) => Some(ty),
            None => {
                self.error(
                    DiagnosticCode::K301,
                    format!("unknown local type `{}`", expr.name),
                    Some(expr.span),
                );
                None
            }
        }
    }

    fn check_executable(&mut self, ty: &Type, span: Span, label: &str) {
        if !self.is_executable(ty) {
            self.error(
                DiagnosticCode::K301,
                format!("{label} has non-executable type {}", ty.display()),
                Some(span),
            );
        }
    }

    fn stage_a_error(&mut self, message: impl Into<String>, span: Span) {
        let message = message.into();
        let text = if self.target_abi == 2 {
            message
        } else {
            format!("{message} ({ADR_034_HINT})")
        };
        self.error(DiagnosticCode::K301, text, Some(span));
    }

    fn reject_stage_a(&mut self, label: &str, span: Span) -> KsirExpr {
        self.stage_a_error(
            format!("{label} is deferred under the frozen LBM 0.1 ABI"),
            span,
        );
        KsirExpr::Int(0, Type::u64(), span)
    }

    /// Choose the canonical type for `Option::None` / `Result::Ok` / `Result::Err`
    /// when the other type parameter cannot be inferred from a payload.
    fn sugar_type(&self, name: &str, variant: &str, payload: Option<&Type>) -> Option<Type> {
        if self.declared.contains_key(name) {
            return None;
        }
        match (name, variant) {
            ("Option", "None") => Some(Type::Option(Box::new(Type::unit()))),
            ("Option", "Some") => payload.map(|ty| Type::Option(Box::new(ty.clone()))),
            ("Result", "Ok") => Some(Type::Result(
                Box::new(payload.cloned().unwrap_or_else(Type::unit)),
                Box::new(Type::unit()),
            )),
            ("Result", "Err") => Some(Type::Result(
                Box::new(Type::unit()),
                Box::new(payload.cloned().unwrap_or_else(Type::unit)),
            )),
            _ => None,
        }
    }

    fn check_expr(&mut self, expr: &Expr) -> KsirExpr {
        if self.depth >= MAX_SEMA_DEPTH {
            self.error(
                DiagnosticCode::K301,
                format!("maximum expression recursion depth ({MAX_SEMA_DEPTH}) exceeded"),
                Some(expr.span()),
            );
            return KsirExpr::Int(0, Type::u64(), expr.span());
        }
        self.depth += 1;
        let checked = self.check_expr_inner(expr);
        self.depth -= 1;
        checked
    }

    fn check_expr_inner(&mut self, expr: &Expr) -> KsirExpr {
        match expr {
            Expr::Int(value, span) => KsirExpr::Int(*value, Type::u64(), *span),
            Expr::Bool(value, span) => KsirExpr::Bool(*value, Type::bool(), *span),
            Expr::Str(_, span) => {
                self.error(
                    DiagnosticCode::K301,
                    "string literals are descriptive only and cannot be lowered to LBM 0.1; use `b\"...\"` bytes",
                    Some(*span),
                );
                KsirExpr::Bytes(Vec::new(), Type::Primitive(PrimitiveType::Bytes), *span)
            }
            Expr::Bytes(bytes, span) => {
                KsirExpr::Bytes(bytes.clone(), Type::Primitive(PrimitiveType::Bytes), *span)
            }
            Expr::Var(name, span) => {
                let ty = self.lookup(name).unwrap_or_else(|| {
                    self.error(
                        DiagnosticCode::K201,
                        format!("undefined variable `{name}`"),
                        Some(*span),
                    );
                    Type::unit()
                });
                KsirExpr::Var(name.clone(), ty, *span)
            }
            Expr::Unary { op, expr, span } => {
                let checked = self.check_expr(expr);
                let (type_op, ksir_op) = unary_op(*op);
                let ty = match check_unary(type_op, checked.ty()) {
                    Ok(ty) => ty,
                    Err(message) => {
                        self.error(DiagnosticCode::K301, message, Some(*span));
                        Type::unit()
                    }
                };
                KsirExpr::Unary {
                    op: ksir_op,
                    expr: Box::new(checked),
                    ty,
                    span: *span,
                }
            }
            Expr::Binary { op, lhs, rhs, span } => {
                // Preserve `>` in the AST for readable diagnostics, then flip
                // to `<` with swapped operands so KSIR / canonical hashes stay
                // byte-identical to the frozen 0.1 encoding.
                let (op, lhs, rhs) = if *op == BinOp::Gt {
                    (BinOp::Lt, rhs.as_ref(), lhs.as_ref())
                } else {
                    (*op, lhs.as_ref(), rhs.as_ref())
                };
                let lhs_checked = self.check_expr(lhs);
                let rhs_checked = self.check_expr(rhs);
                let (type_op, ksir_op): (knot_types::BinaryOp, KsirBinaryOp) = binary_op(op);
                // Stage A `ScOp::Eq`/`Ne` is structural equality over the whole
                // executable value universe; ABI 1 keeps its frozen scalar rules.
                let binary_result = if self.target_abi == 2
                    && matches!(type_op, knot_types::BinaryOp::Eq | knot_types::BinaryOp::Ne)
                    && types_compatible(lhs_checked.ty(), rhs_checked.ty())
                    && lhs_checked.ty().is_stage_a_executable()
                {
                    Ok(Type::bool())
                } else {
                    check_binary(type_op, lhs_checked.ty(), rhs_checked.ty())
                };
                let ty = match binary_result {
                    Ok(ty) => ty,
                    Err(message) => {
                        self.error(DiagnosticCode::K301, message, Some(*span));
                        Type::unit()
                    }
                };
                KsirExpr::Binary {
                    op: ksir_op,
                    lhs: Box::new(lhs_checked),
                    rhs: Box::new(rhs_checked),
                    ty,
                    span: *span,
                }
            }
            Expr::Hash(inner, span) => {
                let inner_checked = self.check_expr(inner);
                if *inner_checked.ty() != Type::Primitive(PrimitiveType::Bytes) {
                    self.error(
                        DiagnosticCode::K301,
                        format!("`hash` expects bytes, got {}", inner_checked.ty().display()),
                        Some(*span),
                    );
                }
                KsirExpr::Hash(Box::new(inner_checked), Type::Hash256, *span)
            }
            Expr::CapCall {
                index,
                capability: symbolic,
                arg,
                span,
            } => {
                let arg_checked = self.check_expr(arg);
                if *arg_checked.ty() != Type::Primitive(PrimitiveType::Bytes) {
                    self.error(
                        DiagnosticCode::K301,
                        format!(
                            "capability call expects bytes argument, got {}",
                            arg_checked.ty().display()
                        ),
                        Some(*span),
                    );
                }
                // Symbolic capability references resolve against the merged
                // capability table, so declaration order cannot silently change
                // the target of a `cap` call (including across modules).
                let resolved_index = match symbolic {
                    Some(CapabilityRef::Id(id)) => {
                        match self.capabilities.iter().position(|cap| cap.id == *id) {
                            Some(found) => found as u32,
                            None => {
                                self.error(
                                    DiagnosticCode::K201,
                                    format!("undeclared capability id `{id}`"),
                                    Some(*span),
                                );
                                return KsirExpr::CapCall {
                                    index: *index,
                                    arg: Box::new(arg_checked),
                                    ty: Type::Primitive(PrimitiveType::Bytes),
                                    span: *span,
                                };
                            }
                        }
                    }
                    Some(CapabilityRef::Operation(operation)) => {
                        let mut matched = self
                            .capabilities
                            .iter()
                            .enumerate()
                            .filter(|(_, cap)| cap.operation == *operation);
                        match (matched.next(), matched.next()) {
                            (Some((found, _)), None) => found as u32,
                            (Some(_), Some(_)) => {
                                self.error(
                                    DiagnosticCode::K201,
                                    format!(
                                        "ambiguous capability operation `{operation}`; use the quoted capability id"
                                    ),
                                    Some(*span),
                                );
                                return KsirExpr::CapCall {
                                    index: *index,
                                    arg: Box::new(arg_checked),
                                    ty: Type::Primitive(PrimitiveType::Bytes),
                                    span: *span,
                                };
                            }
                            (None, _) => {
                                self.error(
                                    DiagnosticCode::K201,
                                    format!("undeclared capability operation `{operation}`"),
                                    Some(*span),
                                );
                                return KsirExpr::CapCall {
                                    index: *index,
                                    arg: Box::new(arg_checked),
                                    ty: Type::Primitive(PrimitiveType::Bytes),
                                    span: *span,
                                };
                            }
                        }
                    }
                    None => *index,
                };
                let Some(capability) = self.capabilities.get(resolved_index as usize) else {
                    self.error(
                        DiagnosticCode::K601,
                        format!("capability index {resolved_index} is not declared"),
                        Some(*span),
                    );
                    return KsirExpr::CapCall {
                        index: resolved_index,
                        arg: Box::new(arg_checked),
                        ty: Type::Primitive(PrimitiveType::Bytes),
                        span: *span,
                    };
                };
                let required_effect = capability_effect(&capability.operation);
                if (self.module_effects & required_effect) != required_effect {
                    self.error(
                        DiagnosticCode::K601,
                        format!(
                            "capability `{}` requires effect not declared by the module",
                            capability.id
                        ),
                        Some(*span),
                    );
                }
                self.effects |= required_effect;
                KsirExpr::CapCall {
                    index: resolved_index,
                    arg: Box::new(arg_checked),
                    ty: Type::Primitive(PrimitiveType::Bytes),
                    span: *span,
                }
            }
            Expr::Call { name, args, span } => {
                let checked_args: Vec<KsirExpr> =
                    args.iter().map(|arg| self.check_expr(arg)).collect();
                let Some((params, returns)) = self.signatures.get(name) else {
                    self.error(
                        DiagnosticCode::K201,
                        format!("undefined function `{name}`"),
                        Some(*span),
                    );
                    return KsirExpr::Call {
                        name: name.clone(),
                        args: checked_args,
                        ty: Type::unit(),
                        span: *span,
                    };
                };
                let actual: Vec<Type> = checked_args.iter().map(|arg| arg.ty().clone()).collect();
                let compatible = params.len() == actual.len()
                    && params
                        .iter()
                        .zip(actual.iter())
                        .all(|(expected, got)| types_compatible(expected, got));
                if !compatible {
                    self.error(
                        DiagnosticCode::K301,
                        format!(
                            "call to `{name}` expects ({}), got ({})",
                            params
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
                }
                let ty = returns.first().cloned().unwrap_or_else(Type::unit);
                KsirExpr::Call {
                    name: name.clone(),
                    args: checked_args,
                    ty,
                    span: *span,
                }
            }
            Expr::StructPack(name, fields, span) => {
                if self.target_abi != 2 {
                    return self.reject_stage_a("struct construction", *span);
                }
                self.check_struct_pack(name, fields, *span)
            }
            Expr::StructGet(inner, field, span) => {
                if self.target_abi != 2 {
                    return self.reject_stage_a("field projection", *span);
                }
                let checked = self.check_expr(inner);
                match checked.ty() {
                    Type::Struct(struct_ty) => {
                        let field_ty = struct_ty
                            .fields
                            .iter()
                            .find(|(name, _)| name == field)
                            .map(|(_, ty)| ty.clone());
                        if let Some(field_ty) = field_ty {
                            KsirExpr::StructGet(Box::new(checked), field.clone(), field_ty, *span)
                        } else {
                            self.error(
                                DiagnosticCode::K301,
                                format!("unknown field `{field}` on struct `{}`", struct_ty.name),
                                Some(*span),
                            );
                            KsirExpr::Int(0, Type::u64(), *span)
                        }
                    }
                    other => {
                        self.error(
                            DiagnosticCode::K301,
                            format!("field projection requires struct, got {}", other.display()),
                            Some(*span),
                        );
                        KsirExpr::Int(0, Type::u64(), *span)
                    }
                }
            }
            Expr::EnumMake(name, variant, payload, span) => {
                if self.target_abi != 2 {
                    return self.reject_stage_a("enum construction", *span);
                }
                self.check_enum_make(name, variant, payload.as_deref(), *span)
            }
            Expr::EnumCase(inner, span) => {
                if self.target_abi != 2 {
                    return self.reject_stage_a("`case_of`", *span);
                }
                let checked = self.check_expr(inner);
                if checked.ty().enum_variants().is_none() {
                    self.error(
                        DiagnosticCode::K301,
                        format!("`case_of` requires enum, got {}", checked.ty().display()),
                        Some(*span),
                    );
                }
                KsirExpr::EnumCase(Box::new(checked), Type::u64(), *span)
            }
            Expr::EnumPayload(inner, enum_name, variant, span) => {
                if self.target_abi != 2 {
                    return self.reject_stage_a("`payload_of`", *span);
                }
                let checked = self.check_expr(inner);
                let Some((actual_name, variants)) = checked.ty().enum_variants() else {
                    self.error(
                        DiagnosticCode::K301,
                        format!("`payload_of` requires enum, got {}", checked.ty().display()),
                        Some(*span),
                    );
                    return KsirExpr::Int(0, Type::u64(), *span);
                };
                if actual_name != enum_name {
                    self.error(
                        DiagnosticCode::K301,
                        format!("`payload_of` expects enum `{enum_name}`, got `{actual_name}`"),
                        Some(*span),
                    );
                    return KsirExpr::Int(0, Type::u64(), *span);
                }
                let Some((_, payload)) = variants.iter().find(|(name, _)| name == variant) else {
                    self.error(
                        DiagnosticCode::K301,
                        format!("unknown variant `{variant}` of enum `{enum_name}`"),
                        Some(*span),
                    );
                    return KsirExpr::Int(0, Type::u64(), *span);
                };
                let Some(payload_ty) = payload.first().cloned() else {
                    self.error(
                        DiagnosticCode::K301,
                        format!("variant `{enum_name}::{variant}` has no payload"),
                        Some(*span),
                    );
                    return KsirExpr::Int(0, Type::u64(), *span);
                };
                KsirExpr::EnumPayload(
                    Box::new(checked),
                    enum_name.clone(),
                    variant.clone(),
                    payload_ty,
                    *span,
                )
            }
            Expr::TuplePack(items, span) => {
                if self.target_abi != 2 {
                    return self.reject_stage_a("tuple construction", *span);
                }
                if items.len() < 2 {
                    self.error(
                        DiagnosticCode::K301,
                        "tuple construction requires at least 2 elements",
                        Some(*span),
                    );
                }
                let checked: Vec<KsirExpr> =
                    items.iter().map(|item| self.check_expr(item)).collect();
                let types: Vec<Type> = checked.iter().map(|item| item.ty().clone()).collect();
                let ty = Type::Tuple(types);
                self.check_executable(&ty, *span, "tuple");
                KsirExpr::TuplePack(checked, ty, *span)
            }
            Expr::TupleGet(inner, index, span) => {
                if self.target_abi != 2 {
                    return self.reject_stage_a("tuple projection", *span);
                }
                let checked = self.check_expr(inner);
                match checked.ty() {
                    Type::Tuple(fields) => {
                        let field_ty = fields.get(*index as usize).cloned();
                        if let Some(field_ty) = field_ty {
                            KsirExpr::TupleGet(Box::new(checked), *index, field_ty, *span)
                        } else {
                            self.error(
                                DiagnosticCode::K301,
                                format!(
                                    "tuple index {index} out of bounds for {} fields",
                                    fields.len()
                                ),
                                Some(*span),
                            );
                            KsirExpr::Int(0, Type::u64(), *span)
                        }
                    }
                    other => {
                        self.error(
                            DiagnosticCode::K301,
                            format!("tuple projection requires tuple, got {}", other.display()),
                            Some(*span),
                        );
                        KsirExpr::Int(0, Type::u64(), *span)
                    }
                }
            }
            Expr::ArrayNew(items, span) => {
                if self.target_abi != 2 {
                    return self.reject_stage_a("array construction", *span);
                }
                if items.len() > STAGE_A_MAX_ARRAY_LEN {
                    self.error(
                        DiagnosticCode::K301,
                        format!("array length exceeds Stage A limit ({STAGE_A_MAX_ARRAY_LEN})"),
                        Some(*span),
                    );
                }
                let checked: Vec<KsirExpr> =
                    items.iter().map(|item| self.check_expr(item)).collect();
                let Some(first) = checked.first() else {
                    let ty = Type::Array(Box::new(Type::unit()), 0);
                    return KsirExpr::ArrayNew(Vec::new(), ty, *span);
                };
                let elem_ty = first.ty().clone();
                for item in checked.iter().skip(1) {
                    if !types_compatible(&elem_ty, item.ty()) {
                        self.error(
                            DiagnosticCode::K301,
                            format!(
                                "array element type mismatch: expected {}, got {}",
                                elem_ty.display(),
                                item.ty().display()
                            ),
                            Some(*span),
                        );
                    }
                }
                let ty = Type::Array(Box::new(elem_ty), checked.len());
                self.check_executable(&ty, *span, "array");
                KsirExpr::ArrayNew(checked, ty, *span)
            }
            Expr::ArrayGet(array, index, span) => {
                if self.target_abi != 2 {
                    return self.reject_stage_a("array indexing", *span);
                }
                let checked_array = self.check_expr(array);
                let checked_index = self.check_expr(index);
                if *checked_index.ty() != Type::u64() {
                    self.error(
                        DiagnosticCode::K301,
                        format!(
                            "array index must be u64, got {}",
                            checked_index.ty().display()
                        ),
                        Some(*span),
                    );
                }
                let elem_ty = match checked_array.ty() {
                    Type::Array(elem, _) => Some((**elem).clone()),
                    _ => None,
                };
                match elem_ty {
                    Some(elem_ty) => KsirExpr::ArrayGet(
                        Box::new(checked_array),
                        Box::new(checked_index),
                        elem_ty,
                        *span,
                    ),
                    None => {
                        self.error(
                            DiagnosticCode::K301,
                            format!(
                                "array indexing requires array, got {}",
                                checked_array.ty().display()
                            ),
                            Some(*span),
                        );
                        KsirExpr::Int(0, Type::u64(), *span)
                    }
                }
            }
            Expr::ArraySet(array, index, value, span) => {
                if self.target_abi != 2 {
                    return self.reject_stage_a("`array_set`", *span);
                }
                let checked_array = self.check_expr(array);
                let checked_index = self.check_expr(index);
                let checked_value = self.check_expr(value);
                if *checked_index.ty() != Type::u64() {
                    self.error(
                        DiagnosticCode::K301,
                        format!(
                            "array index must be u64, got {}",
                            checked_index.ty().display()
                        ),
                        Some(*span),
                    );
                }
                match checked_array.ty() {
                    Type::Array(elem, _) => {
                        if !types_compatible(elem, checked_value.ty()) {
                            self.error(
                                DiagnosticCode::K301,
                                format!(
                                    "`array_set` expects element {}, got {}",
                                    elem.display(),
                                    checked_value.ty().display()
                                ),
                                Some(*span),
                            );
                        }
                        let ty = checked_array.ty().clone();
                        KsirExpr::ArraySet(
                            Box::new(checked_array),
                            Box::new(checked_index),
                            Box::new(checked_value),
                            ty,
                            *span,
                        )
                    }
                    other => {
                        self.error(
                            DiagnosticCode::K301,
                            format!("`array_set` requires array, got {}", other.display()),
                            Some(*span),
                        );
                        KsirExpr::Int(0, Type::u64(), *span)
                    }
                }
            }
        }
    }

    fn check_struct_pack(&mut self, name: &str, fields: &[(String, Expr)], span: Span) -> KsirExpr {
        let Some(Type::Struct(struct_ty)) = self.declared.get(name).cloned() else {
            self.error(
                DiagnosticCode::K301,
                format!("`{name}` is not a declared struct type"),
                Some(span),
            );
            return KsirExpr::Int(0, Type::u64(), span);
        };
        let mut by_name: HashMap<&str, &Expr> = HashMap::new();
        for (field_name, value) in fields {
            if by_name.insert(field_name.as_str(), value).is_some() {
                self.error(
                    DiagnosticCode::K301,
                    format!("duplicate field `{field_name}` in struct `{name}`"),
                    Some(span),
                );
            }
            if !struct_ty
                .fields
                .iter()
                .any(|(expected, _)| expected == field_name)
            {
                self.error(
                    DiagnosticCode::K301,
                    format!("unknown field `{field_name}` for struct `{name}`"),
                    Some(span),
                );
            }
        }
        for (expected_name, _) in &struct_ty.fields {
            if !by_name.contains_key(expected_name.as_str()) {
                self.error(
                    DiagnosticCode::K301,
                    format!("missing field `{expected_name}` for struct `{name}`"),
                    Some(span),
                );
            }
        }
        let mut packed = Vec::with_capacity(struct_ty.fields.len());
        for (expected_name, expected_ty) in &struct_ty.fields {
            let Some(value) = by_name.get(expected_name.as_str()) else {
                continue;
            };
            let checked = self.check_expr(value);
            if !types_compatible(expected_ty, checked.ty()) {
                self.error(
                    DiagnosticCode::K301,
                    format!(
                        "struct `{name}` field `{expected_name}` expects {}, got {}",
                        expected_ty.display(),
                        checked.ty().display()
                    ),
                    Some(span),
                );
            }
            packed.push((expected_name.clone(), checked));
        }
        let ty = Type::Struct(struct_ty);
        self.check_executable(&ty, span, &format!("struct `{name}`"));
        KsirExpr::StructPack(name.into(), packed, ty, span)
    }

    fn check_enum_make(
        &mut self,
        name: &str,
        variant: &str,
        payload: Option<&Expr>,
        span: Span,
    ) -> KsirExpr {
        let declared_ty = self.declared.get(name).cloned();
        let checked_payload = payload.map(|expr| self.check_expr(expr));
        let payload_ty = checked_payload.as_ref().map(|expr| expr.ty());

        if let Some(ty) = self.sugar_type(name, variant, payload_ty) {
            let (_, variants) = ty
                .enum_variants()
                .expect("canonical Option/Result sugar is an enum");
            let expected = variants
                .iter()
                .find(|(v, _)| v == variant)
                .expect("sugar variant");
            if expected.1.is_empty() != checked_payload.is_none()
                || !expected
                    .1
                    .iter()
                    .zip(payload_ty)
                    .all(|(expected_ty, actual_ty)| types_compatible(expected_ty, actual_ty))
            {
                self.error(
                    DiagnosticCode::K301,
                    format!("payload mismatch for variant `{name}::{variant}`"),
                    Some(span),
                );
            }
            self.check_executable(&ty, span, &format!("enum `{name}`"));
            return KsirExpr::EnumMake(
                name.into(),
                variant.into(),
                checked_payload.map(Box::new),
                ty,
                span,
            );
        }

        let Some(Type::Enum(enum_ty)) = declared_ty else {
            self.error(
                DiagnosticCode::K301,
                format!("`{name}` is not a declared enum type"),
                Some(span),
            );
            return KsirExpr::Int(0, Type::u64(), span);
        };
        let Some((_, expected_payload)) = enum_ty.variants.iter().find(|(v, _)| v == variant)
        else {
            self.error(
                DiagnosticCode::K301,
                format!("unknown variant `{variant}` of enum `{name}`"),
                Some(span),
            );
            return KsirExpr::Int(0, Type::u64(), span);
        };
        let payload_ok = expected_payload.len() == checked_payload.as_ref().map_or(0, |_| 1)
            && expected_payload
                .iter()
                .zip(payload_ty)
                .all(|(expected_ty, actual_ty)| types_compatible(expected_ty, actual_ty));
        if !payload_ok {
            self.error(
                DiagnosticCode::K301,
                format!("payload mismatch for variant `{name}::{variant}`"),
                Some(span),
            );
        }
        let ty = Type::Enum(EnumType {
            name: enum_ty.name.clone(),
            variants: enum_ty.variants.clone(),
        });
        self.check_executable(&ty, span, &format!("enum `{name}`"));
        KsirExpr::EnumMake(
            name.into(),
            variant.into(),
            checked_payload.map(Box::new),
            ty,
            span,
        )
    }

    fn lookup(&self, name: &str) -> Option<Type> {
        for scope in self.scopes.iter().rev() {
            if let Some(ty) = scope.get(name) {
                return Some(ty.clone());
            }
        }
        None
    }

    fn error(&mut self, code: DiagnosticCode, message: impl Into<String>, span: Option<Span>) {
        self.diagnostics
            .push(Diagnostic::error(code, message, span));
    }
}

fn all_paths_return(stmts: &[KsirStmt]) -> bool {
    stmts.last().is_some_and(|stmt| match stmt {
        KsirStmt::Return { .. } => true,
        KsirStmt::If {
            then_body,
            else_body,
            ..
        } => all_paths_return(then_body) && all_paths_return(else_body),
        KsirStmt::Let { .. } => false,
    })
}

fn capability_effect(operation: &str) -> u64 {
    match operation {
        "FILE_READ" => 1 << 0,
        "FILE_WRITE" => 1 << 1,
        "NET_CONNECT" => 1 << 2,
        "CLOCK_READ" => 1 << 4,
        "CRYPTO_SIGN" => 1 << 7,
        _ => 0,
    }
}
