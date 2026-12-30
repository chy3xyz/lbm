//! Type checking and AST-to-KSIR expression/statement construction.

use std::collections::HashMap;

use knot_ast::{Expr, Stmt};
use knot_diagnostics::{Diagnostic, DiagnosticCode, Span};
use knot_ksir::{CapabilitySpec, KsirBinaryOp, KsirExpr, KsirParam, KsirStmt};
use knot_types::{PrimitiveType, Type, check_binary, check_unary, types_compatible};

use crate::{binary_op, unary_op};

/// Function-level type checker emitting typed KSIR statements.
pub(crate) struct FunctionChecker<'a> {
    signatures: &'a HashMap<String, (Vec<Type>, Vec<Type>)>,
    capabilities: &'a [CapabilitySpec],
    module_effects: u64,
    diagnostics: &'a mut Vec<Diagnostic>,
    scopes: Vec<HashMap<String, Type>>,
    /// Union of effect bits exercised by the function body.
    pub effects: u64,
}

impl<'a> FunctionChecker<'a> {
    pub fn new(
        signatures: &'a HashMap<String, (Vec<Type>, Vec<Type>)>,
        capabilities: &'a [CapabilitySpec],
        module_effects: u64,
        diagnostics: &'a mut Vec<Diagnostic>,
    ) -> Self {
        Self {
            signatures,
            capabilities,
            module_effects,
            diagnostics,
            scopes: Vec::new(),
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
                let declared = ty
                    .as_ref()
                    .and_then(|expr| match Type::parse_name(&expr.name) {
                        Some(ty) => Some(ty),
                        None => {
                            self.error(
                                DiagnosticCode::K301,
                                format!("unknown local type `{}`", expr.name),
                                Some(expr.span),
                            );
                            None
                        }
                    });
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
                if !final_ty.is_lbm_executable() {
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
                if actual != expected {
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

    fn check_expr(&mut self, expr: &Expr) -> KsirExpr {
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
                let lhs_checked = self.check_expr(lhs);
                let rhs_checked = self.check_expr(rhs);
                let (type_op, ksir_op): (knot_types::BinaryOp, KsirBinaryOp) = binary_op(*op);
                let ty = match check_binary(type_op, lhs_checked.ty(), rhs_checked.ty()) {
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
            Expr::CapCall { index, arg, span } => {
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
                let Some(capability) = self.capabilities.get(*index as usize) else {
                    self.error(
                        DiagnosticCode::K601,
                        format!("capability index {index} is not declared"),
                        Some(*span),
                    );
                    return KsirExpr::CapCall {
                        index: *index,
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
                    index: *index,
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
                if *params != actual {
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
        }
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
