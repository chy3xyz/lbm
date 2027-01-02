//! Type checking and AST-to-KSIR expression/statement construction.
//!
//! ABI 2 (ADR-034 Stage A) adds structured values to the checked expression
//! grammar while leaving ABI 1 diagnostics and KSIR byte-for-byte unchanged.

use std::collections::{HashMap, HashSet};

use knot_ast::{
    BinOp, CapabilityRef, ExportKind, Expr, MatchArm, MatchPattern, Stmt, TypeExpr, Word,
};
use knot_diagnostics::{Diagnostic, DiagnosticCode, Span};
use knot_ksir::{CapabilitySpec, KsirBinaryOp, KsirExpr, KsirParam, KsirStmt};
use knot_types::{
    EnumType, PrimitiveType, STAGE_A_MAX_ARRAY_LEN, Type, check_binary, check_unary,
    types_compatible,
};

use crate::{VisibilityCheck, binary_op, resolve_type_expr_with, unary_op};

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
    visibility: Option<&'a VisibilityCheck>,
    diagnostics: &'a mut Vec<Diagnostic>,
    scopes: Vec<HashMap<String, Type>>,
    depth: usize,
    /// Local names occurring in the current function (reserved for match temps).
    reserved_names: HashSet<String>,
    /// Monotonic counter for fresh `match` temporary bindings.
    match_counter: usize,
    /// Contextual expected type for uninferable Stage A `Option::None` /
    /// `Result::Ok` / `Result::Err` type parameters (consumed once).
    expected_sugar: Option<Type>,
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
        visibility: Option<&'a VisibilityCheck>,
        diagnostics: &'a mut Vec<Diagnostic>,
    ) -> Self {
        Self {
            signatures,
            declared,
            capabilities,
            module_effects,
            target_abi,
            visibility,
            diagnostics,
            scopes: Vec::new(),
            depth: 0,
            reserved_names: HashSet::new(),
            match_counter: 0,
            expected_sugar: None,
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
            self.reserved_names.insert(param.name.clone());
        }
        collect_stmt_names(body, &mut self.reserved_names);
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
            checked.extend(self.check_stmt(stmt, expected_returns));
        }
        checked
    }

    fn check_stmt(&mut self, stmt: &Stmt, expected_returns: &[Type]) -> Vec<KsirStmt> {
        match stmt {
            Stmt::Let {
                name,
                ty,
                value,
                span,
            } => {
                let declared = ty.as_ref().and_then(|expr| self.resolve_local_type(expr));
                let saved_expected = self.expected_sugar.take();
                if self.target_abi == 2 {
                    self.expected_sugar = declared.clone();
                }
                let expression = self.check_expr(value);
                self.expected_sugar = saved_expected;
                let inferred = expression.ty().clone();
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
                vec![KsirStmt::Let {
                    name: name.text.clone(),
                    ty: final_ty,
                    value: expression,
                    span: *span,
                }]
            }
            Stmt::Return { value, span } => {
                let expected: Vec<Type> = if expected_returns.is_empty() {
                    vec![Type::unit()]
                } else {
                    expected_returns.to_vec()
                };
                let saved_expected = self.expected_sugar.take();
                if self.target_abi == 2 {
                    self.expected_sugar = expected.first().cloned();
                }
                let checked_value = value.as_ref().map(|expr| self.check_expr(expr));
                self.expected_sugar = saved_expected;
                let actual = checked_value
                    .as_ref()
                    .map(|expr| vec![expr.ty().clone()])
                    .unwrap_or_else(|| vec![Type::unit()]);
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
                vec![KsirStmt::Return {
                    value: checked_value,
                    span: *span,
                }]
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
                vec![KsirStmt::If {
                    condition: checked_condition,
                    then_body: then_checked,
                    else_body: else_checked,
                    span: *span,
                }]
            }
            Stmt::Match {
                scrutinee,
                arms,
                span,
            } => self.normalize_match(scrutinee, arms, *span, expected_returns),
        }
    }

    /// Normalize `match` into a single temporary `let` binding plus a chain of
    /// `if case_of(tmp) == index { ... } else { ... }` statements, then type
    /// check the generated statements through the existing KSIR path.
    fn normalize_match(
        &mut self,
        scrutinee: &Expr,
        arms: &[MatchArm],
        span: Span,
        expected_returns: &[Type],
    ) -> Vec<KsirStmt> {
        // Infer the scrutinee type once without emitting diagnostics: the
        // generated temporary `let` below checks it again as part of the
        // normalized statement chain.
        let saved_diagnostics = std::mem::take(self.diagnostics);
        let checked_scrutinee = self.check_expr(scrutinee);
        let scrutinee_diagnostics = std::mem::replace(self.diagnostics, saved_diagnostics);
        let Some((enum_name, variants)) = checked_scrutinee.ty().enum_variants() else {
            self.diagnostics.extend(scrutinee_diagnostics);
            self.error(
                DiagnosticCode::K301,
                format!(
                    "`match` scrutinee must be an enum, `Option` or `Result`, got {}",
                    checked_scrutinee.ty().display()
                ),
                Some(scrutinee.span()),
            );
            return Vec::new();
        };
        let mut seen = HashSet::new();
        let mut wildcard_seen = false;
        let mut invalid = false;
        for arm in arms {
            match &arm.pattern {
                MatchPattern::Wildcard => {
                    if wildcard_seen {
                        self.error(
                            DiagnosticCode::K201,
                            "duplicate `_` wildcard arm in `match`",
                            Some(arm.span),
                        );
                        invalid = true;
                    }
                    wildcard_seen = true;
                }
                MatchPattern::Enum(name, variant, binding) => {
                    self.check_visibility(name, ExportKind::Type, arm.span);
                    if wildcard_seen {
                        self.error(
                            DiagnosticCode::K201,
                            "unreachable arm after `_` wildcard in `match`",
                            Some(arm.span),
                        );
                        invalid = true;
                    }
                    if name.as_str() != enum_name {
                        self.error(
                            DiagnosticCode::K201,
                            format!(
                                "unknown enum `{name}` in `match` pattern (expected `{enum_name}`)"
                            ),
                            Some(arm.span),
                        );
                        invalid = true;
                        continue;
                    }
                    let Some((_, payload)) =
                        variants.iter().find(|(candidate, _)| candidate == variant)
                    else {
                        self.error(
                            DiagnosticCode::K201,
                            format!("unknown variant `{name}::{variant}` in `match` pattern"),
                            Some(arm.span),
                        );
                        invalid = true;
                        continue;
                    };
                    if !seen.insert(variant.clone()) {
                        self.error(
                            DiagnosticCode::K201,
                            format!("duplicate `match` arm for variant `{name}::{variant}`"),
                            Some(arm.span),
                        );
                        invalid = true;
                    }
                    if let Some(binding) = binding.as_deref().filter(|name| *name != "_") {
                        if payload.len() != 1 {
                            self.error(
                                DiagnosticCode::K301,
                                format!(
                                    "variant `{name}::{variant}` has no payload for binding `{binding}`"
                                ),
                                Some(arm.span),
                            );
                            invalid = true;
                        }
                    }
                }
            }
        }
        if !wildcard_seen {
            let missing: Vec<&str> = variants
                .iter()
                .filter(|(variant, _)| !seen.contains(variant))
                .map(|(variant, _)| variant.as_str())
                .collect();
            if !missing.is_empty() {
                self.error(
                    DiagnosticCode::K301,
                    format!(
                        "non-exhaustive `match` on `{enum_name}`: missing variants {}",
                        missing.join(", ")
                    ),
                    Some(span),
                );
                invalid = true;
            }
        }
        if invalid || arms.is_empty() {
            self.diagnostics.extend(scrutinee_diagnostics);
            return Vec::new();
        }
        drop(scrutinee_diagnostics);

        let temp = self.fresh_match_temp();
        let temp_span = span;
        // The final arm is unconditional: exhaustive enums need no redundant
        // trailing case check, and `_` is necessarily the final arm.
        let last = arms.last().expect("arms checked non-empty");
        let mut tail = Self::arm_return(&temp, temp_span, last);
        for arm in arms[..arms.len() - 1].iter().rev() {
            let MatchPattern::Enum(_, variant, _) = &arm.pattern else {
                // Wildcard arms are only legal as the last arm (validated above).
                continue;
            };
            let Some(index) = variants
                .iter()
                .position(|(candidate, _)| candidate == variant)
            else {
                continue;
            };
            let condition = Expr::Binary {
                op: BinOp::Eq,
                lhs: Box::new(Expr::EnumCase(
                    Box::new(Expr::Var(temp.clone(), temp_span)),
                    arm.span,
                )),
                rhs: Box::new(Expr::Int(index as u64, arm.span)),
                span: arm.span,
            };
            tail = vec![Stmt::If {
                condition,
                then_body: Self::arm_return(&temp, temp_span, arm),
                else_body: tail,
                span: arm.span,
            }];
        }
        let mut normalized = vec![Stmt::Let {
            name: Word {
                text: temp,
                span: temp_span,
            },
            ty: None,
            value: scrutinee.clone(),
            span: temp_span,
        }];
        normalized.extend(tail);
        self.check_stmts(&normalized, expected_returns)
    }

    fn arm_return(temp: &str, temp_span: Span, arm: &MatchArm) -> Vec<Stmt> {
        let mut body = Vec::new();
        if let MatchPattern::Enum(name, variant, Some(binding)) = &arm.pattern {
            if binding != "_" {
                body.push(Stmt::Let {
                    name: Word {
                        text: binding.clone(),
                        span: arm.span,
                    },
                    ty: None,
                    value: Expr::EnumPayload(
                        Box::new(Expr::Var(temp.to_string(), temp_span)),
                        name.clone(),
                        variant.clone(),
                        arm.span,
                    ),
                    span: arm.span,
                });
            }
        }
        body.push(Stmt::Return {
            value: Some(arm.body.clone()),
            span: arm.span,
        });
        body
    }

    fn fresh_match_temp(&mut self) -> String {
        loop {
            let name = format!("__match_tmp_{}", self.match_counter);
            self.match_counter += 1;
            if self.reserved_names.insert(name.clone()) {
                return name;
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
                self.visibility,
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

    /// Refine canonical `Option::None` / `Result::Ok` / `Result::Err` sugar
    /// with the contextual type of a `let` annotation or `return` signature.
    /// The expected type is Stage-A-executable and must match the canonical
    /// enum shape; otherwise the original canonical `unit` form is kept.
    fn refine_sugar_type(&mut self, name: &str, variant: &str, canonical: &Type) -> Type {
        let Some(expected) = self.expected_sugar.take() else {
            return canonical.clone();
        };
        match (name, variant, &expected) {
            ("Option", "None", Type::Option(inner)) if inner.is_stage_a_executable() => {
                Type::Option(inner.clone())
            }
            ("Result", "Ok", Type::Result(ok, err))
                if ok.is_stage_a_executable() && err.is_stage_a_executable() =>
            {
                Type::Result(ok.clone(), err.clone())
            }
            ("Result", "Err", Type::Result(ok, err))
                if ok.is_stage_a_executable() && err.is_stage_a_executable() =>
            {
                Type::Result(ok.clone(), err.clone())
            }
            _ => canonical.clone(),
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
                self.check_visibility(name, ExportKind::Function, *span);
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
                self.check_visibility(name, ExportKind::Type, *span);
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
                self.check_visibility(name, ExportKind::Type, *span);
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
                self.check_visibility(enum_name, ExportKind::Type, *span);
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
            let ty = self.refine_sugar_type(name, variant, &ty);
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

    fn check_visibility(&mut self, name: &str, kind: ExportKind, span: Span) {
        if let Some(check) = self.visibility {
            check.check(name, kind, span, self.diagnostics);
        }
    }
}

fn collect_stmt_names(stmts: &[Stmt], names: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            Stmt::Let { name, value, .. } => {
                names.insert(name.text.clone());
                collect_expr_names(value, names);
            }
            Stmt::Return { value, .. } => {
                if let Some(value) = value {
                    collect_expr_names(value, names);
                }
            }
            Stmt::If {
                condition,
                then_body,
                else_body,
                ..
            } => {
                collect_expr_names(condition, names);
                collect_stmt_names(then_body, names);
                collect_stmt_names(else_body, names);
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                collect_expr_names(scrutinee, names);
                for arm in arms {
                    if let MatchPattern::Enum(_, _, Some(binding)) = &arm.pattern {
                        names.insert(binding.clone());
                    }
                    collect_expr_names(&arm.body, names);
                }
            }
        }
    }
}

fn collect_expr_names(expr: &Expr, names: &mut HashSet<String>) {
    match expr {
        Expr::Var(name, _) => {
            names.insert(name.clone());
        }
        Expr::Unary { expr, .. } => collect_expr_names(expr, names),
        Expr::Binary { lhs, rhs, .. } => {
            collect_expr_names(lhs, names);
            collect_expr_names(rhs, names);
        }
        Expr::Hash(inner, _)
        | Expr::EnumCase(inner, _)
        | Expr::StructGet(inner, _, _)
        | Expr::TupleGet(inner, _, _)
        | Expr::ArrayGet(inner, _, _)
        | Expr::CapCall { arg: inner, .. } => collect_expr_names(inner, names),
        Expr::Call { args, .. } | Expr::TuplePack(args, _) | Expr::ArrayNew(args, _) => {
            for arg in args {
                collect_expr_names(arg, names);
            }
        }
        Expr::StructPack(_, fields, _) => {
            for (_, value) in fields {
                collect_expr_names(value, names);
            }
        }
        Expr::EnumMake(_, _, payload, _) => {
            if let Some(payload) = payload {
                collect_expr_names(payload, names);
            }
        }
        Expr::ArraySet(array, index, value, _) => {
            collect_expr_names(array, names);
            collect_expr_names(index, names);
            collect_expr_names(value, names);
        }
        Expr::EnumPayload(inner, _, _, _) => collect_expr_names(inner, names),
        Expr::Int(_, _) | Expr::Bool(_, _) | Expr::Str(_, _) | Expr::Bytes(_, _) => {}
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
