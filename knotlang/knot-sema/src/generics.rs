//! Frontend monomorphization of generic functions (ADR-039).
//!
//! Generic functions exist only in the AST and semantic analysis. Every function
//! emitted into KSIR has concrete parameter and return types, so `knot-sc-lower`,
//! `knot-lowering`, the verifier, the runtime and both binary formats are
//! unchanged.

use std::collections::{HashMap, HashSet};

use knot_ast::{FunctionDecl, StructuredType, Word};
use knot_diagnostics::{Diagnostic, DiagnosticCode, Span};
use knot_ksir::KsirParam;
use knot_types::{Type, types_compatible};

use crate::{VisibilityCheck, check_executable_type, resolve_structured_type};

/// Maximum number of type parameters declared on one function.
pub(crate) const MAX_TYPE_PARAMS: usize = 8;
/// Maximum number of monomorphized instances per compilation unit.
pub(crate) const MAX_MONOMORPHIZATIONS: usize = 64;
/// Maximum nesting depth of monomorphized call chains.
pub(crate) const MAX_INSTANTIATION_DEPTH: usize = 16;
/// Diagnostic pointer required by ADR-039 D4.
pub(crate) const ADR_039_HINT: &str = "ADR-039";

/// Concrete signature template of a generic function declaration.
#[derive(Clone, Debug)]
pub(crate) struct GenericSignature {
    pub(crate) type_params: Vec<String>,
    pub(crate) param_names: Vec<Word>,
    pub(crate) param_types: Vec<StructuredType>,
    pub(crate) return_types: Vec<StructuredType>,
    pub(crate) decl_index: usize,
}

/// A monomorphized instance whose body has not yet been checked.
pub(crate) struct QueuedInstance {
    pub(crate) name: String,
    pub(crate) params: Vec<KsirParam>,
    pub(crate) returns: Vec<Type>,
    pub(crate) bindings: HashMap<String, Type>,
    pub(crate) decl_index: usize,
}

/// Deterministic frontend monomorphization state for one compilation unit.
#[derive(Default)]
pub(crate) struct Monomorphizer {
    pub(crate) signatures: HashMap<String, (Vec<Type>, Vec<Type>)>,
    generics: HashMap<String, GenericSignature>,
    instantiated: HashMap<(String, Vec<Type>), String>,
    instance_count: usize,
    active: Vec<String>,
    queue: Vec<QueuedInstance>,
}

impl Monomorphizer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Register a generic function declaration and validate its type parameters.
    ///
    /// Returns `false` when the declaration is malformed; diagnostics carry the
    /// exact declaration span.
    pub(crate) fn register(
        &mut self,
        decl: &FunctionDecl,
        decl_index: usize,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> bool {
        let name = decl.name.text.clone();
        let mut params = Vec::new();
        let mut seen = HashSet::new();
        if decl.type_params.len() > MAX_TYPE_PARAMS {
            self.error(
                format!(
                    "generic function `{name}` declares {} type parameters (limit {MAX_TYPE_PARAMS})",
                    decl.type_params.len()
                ),
                decl.span,
                diagnostics,
            );
            return false;
        }
        for param in &decl.type_params {
            let text = param.text.trim().to_string();
            if text.is_empty() || !seen.insert(text.clone()) {
                self.error(
                    format!("duplicate or empty type parameter in generic function `{name}`"),
                    param.span,
                    diagnostics,
                );
                return false;
            }
            params.push(text);
        }
        if self.signatures.contains_key(&name) || self.generics.contains_key(&name) {
            self.error(
                format!("duplicate function declaration `{name}`"),
                decl.span,
                diagnostics,
            );
            return false;
        }
        let mut param_names = Vec::new();
        let mut param_types = Vec::new();
        for param in &decl.params {
            let Some(expr) = &param.type_expr else {
                self.error(
                    format!("generic function `{name}` requires structured parameter types"),
                    param.span,
                    diagnostics,
                );
                return false;
            };
            param_names.push(param.name.clone());
            param_types.push(expr.kind.clone());
        }
        let Some(return_expr) = &decl.type_expr else {
            self.error(
                format!("generic function `{name}` requires a structured return type"),
                decl.return_type_span,
                diagnostics,
            );
            return false;
        };
        self.generics.insert(
            name,
            GenericSignature {
                type_params: params,
                param_names,
                param_types,
                return_types: vec![return_expr.kind.clone()],
                decl_index,
            },
        );
        true
    }

    /// Resolve a call to a generic function, returning its mangled concrete name.
    ///
    /// `Ok(None)` means the callee is not generic and the caller should use the
    /// standard signature lookup path. `Err(())` means a diagnostic was emitted.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn resolve_call(
        &mut self,
        name: &str,
        type_args: Option<&[Type]>,
        actual: &[Type],
        span: Span,
        declared: &HashMap<String, Type>,
        target_abi: u16,
        visibility: Option<&VisibilityCheck>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<Option<String>, ()> {
        let Some(signature) = self.generics.get(name).cloned() else {
            return Ok(None);
        };
        let type_param_set: HashSet<String> = signature.type_params.iter().cloned().collect();
        let bindings = match type_args {
            Some(explicit) => {
                if explicit.len() != signature.type_params.len() {
                    self.error(
                        format!(
                            "generic function `{name}` expects {} explicit type arguments, got {}",
                            signature.type_params.len(),
                            explicit.len()
                        ),
                        span,
                        diagnostics,
                    );
                    return Err(());
                }
                let mut bindings = HashMap::new();
                for (param, ty) in signature.type_params.iter().zip(explicit.iter()) {
                    check_executable_type(ty, span, "type argument", target_abi, diagnostics);
                    bindings.insert(param.clone(), ty.clone());
                }
                bindings
            }
            None => {
                if signature.param_types.len() != actual.len() {
                    self.error(
                        format!(
                            "generic function `{name}` expects {} arguments, got {}",
                            signature.param_types.len(),
                            actual.len()
                        ),
                        span,
                        diagnostics,
                    );
                    return Err(());
                }
                let mut bindings = HashMap::new();
                for (pattern, concrete) in signature.param_types.iter().zip(actual.iter()) {
                    if !unify_type(pattern, concrete, &type_param_set, declared, &mut bindings) {
                        self.error(
                            format!(
                                "cannot infer type parameters of generic function `{name}` from argument type {}",
                                concrete.display()
                            ),
                            span,
                            diagnostics,
                        );
                        return Err(());
                    }
                }
                for param in &signature.type_params {
                    if !bindings.contains_key(param) {
                        self.error(
                            format!(
                                "cannot infer type parameter `{param}` of generic function `{name}`; pass explicit type arguments"
                            ),
                            span,
                            diagnostics,
                        );
                        return Err(());
                    }
                }
                bindings
            }
        };

        let ordered: Vec<Type> = signature
            .type_params
            .iter()
            .map(|param| bindings.get(param).cloned().expect("bound above"))
            .collect();
        let mangled = format!(
            "{name}<{}>",
            ordered
                .iter()
                .map(Type::display)
                .collect::<Vec<_>>()
                .join(", ")
        );
        if self.active.contains(&mangled) {
            self.error(
                format!("recursive generic instantiation of `{mangled}` is not allowed"),
                span,
                diagnostics,
            );
            return Err(());
        }
        if let Some(cached) = self.instantiated.get(&(name.to_string(), ordered.clone())) {
            return Ok(Some(cached.clone()));
        }
        if self.instance_count >= MAX_MONOMORPHIZATIONS {
            self.error(
                format!("monomorphization limit ({MAX_MONOMORPHIZATIONS} instances) exceeded at `{mangled}`"),
                span,
                diagnostics,
            );
            return Err(());
        }
        if self.active.len() >= MAX_INSTANTIATION_DEPTH {
            self.error(
                format!("monomorphization depth limit ({MAX_INSTANTIATION_DEPTH}) exceeded at `{mangled}`"),
                span,
                diagnostics,
            );
            return Err(());
        }

        let mut params = Vec::new();
        let mut param_types = Vec::new();
        for (param_name, pattern) in signature
            .param_names
            .iter()
            .zip(signature.param_types.iter())
        {
            let Some(ty) = substitute_type(
                pattern,
                &type_param_set,
                &bindings,
                declared,
                target_abi,
                visibility,
                span,
                diagnostics,
            ) else {
                return Err(());
            };
            check_executable_type(
                &ty,
                param_name.span,
                &format!("parameter `{}`", param_name.text),
                target_abi,
                diagnostics,
            );
            params.push(KsirParam {
                name: param_name.text.clone(),
                ty: ty.clone(),
            });
            param_types.push(ty);
        }

        let mut return_types = Vec::new();
        for pattern in &signature.return_types {
            let Some(ty) = substitute_type(
                pattern,
                &type_param_set,
                &bindings,
                declared,
                target_abi,
                visibility,
                span,
                diagnostics,
            ) else {
                return Err(());
            };
            check_executable_type(&ty, span, "return type", target_abi, diagnostics);
            return_types.extend(normalize_returns(ty));
        }

        let compatible = param_types.len() == actual.len()
            && param_types
                .iter()
                .zip(actual.iter())
                .all(|(expected, got)| types_compatible(expected, got));
        if !compatible {
            self.error(
                format!(
                    "call to `{name}` expects ({}), got ({})",
                    param_types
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
                span,
                diagnostics,
            );
            return Err(());
        }

        self.signatures
            .insert(mangled.clone(), (param_types, return_types.clone()));
        self.instantiated
            .insert((name.to_string(), ordered), mangled.clone());
        self.instance_count += 1;
        self.queue.push(QueuedInstance {
            name: mangled.clone(),
            params,
            returns: return_types,
            bindings,
            decl_index: signature.decl_index,
        });
        Ok(Some(mangled))
    }

    pub(crate) fn pop_queue(&mut self) -> Option<QueuedInstance> {
        if self.queue.is_empty() {
            None
        } else {
            Some(self.queue.remove(0))
        }
    }

    pub(crate) fn push_active(&mut self, name: String) {
        self.active.push(name);
    }

    pub(crate) fn pop_active(&mut self) {
        self.active.pop();
    }

    fn error(&self, message: String, span: Span, diagnostics: &mut Vec<Diagnostic>) {
        diagnostics.push(
            Diagnostic::error(
                DiagnosticCode::K301,
                format!("{message} ({ADR_039_HINT})"),
                Some(span),
            )
            .with_help("generic functions are monomorphized at compile time; see ADR-039"),
        );
    }
}

fn normalize_returns(ty: Type) -> Vec<Type> {
    if ty == Type::unit() {
        Vec::new()
    } else {
        vec![ty]
    }
}

fn unify_type(
    pattern: &StructuredType,
    concrete: &Type,
    type_params: &HashSet<String>,
    declared: &HashMap<String, Type>,
    bindings: &mut HashMap<String, Type>,
) -> bool {
    match pattern {
        StructuredType::Base(name) if type_params.contains(name) => {
            if let Some(prev) = bindings.get(name) {
                prev == concrete
            } else {
                bindings.insert(name.clone(), concrete.clone());
                true
            }
        }
        StructuredType::Base(name) => Type::parse_expr(name)
            .or_else(|| declared.get(name).cloned())
            .is_some_and(|resolved| types_compatible(&resolved, concrete)),
        StructuredType::Tuple(items) => {
            let Type::Tuple(concretes) = concrete else {
                return false;
            };
            items.len() == concretes.len()
                && items
                    .iter()
                    .zip(concretes.iter())
                    .all(|(item, actual)| unify_type(item, actual, type_params, declared, bindings))
        }
        StructuredType::Array(inner, len) => {
            let Type::Array(concrete_inner, concrete_len) = concrete else {
                return false;
            };
            len == concrete_len
                && unify_type(inner, concrete_inner, type_params, declared, bindings)
        }
        StructuredType::Option(inner) => {
            let Type::Option(concrete_inner) = concrete else {
                return false;
            };
            unify_type(inner, concrete_inner, type_params, declared, bindings)
        }
        StructuredType::Result(ok, err) => {
            let Type::Result(concrete_ok, concrete_err) = concrete else {
                return false;
            };
            unify_type(ok, concrete_ok, type_params, declared, bindings)
                && unify_type(err, concrete_err, type_params, declared, bindings)
        }
        StructuredType::Reference(inner) => {
            let Type::Reference(concrete_inner) = concrete else {
                return false;
            };
            unify_type(inner, concrete_inner, type_params, declared, bindings)
        }
        StructuredType::Applied(_, _) => false,
    }
}

/// Substitute type parameters in a structured type expression with concrete types.
#[allow(clippy::too_many_arguments)]
pub(crate) fn substitute_type(
    pattern: &StructuredType,
    type_params: &HashSet<String>,
    bindings: &HashMap<String, Type>,
    declared: &HashMap<String, Type>,
    target_abi: u16,
    visibility: Option<&VisibilityCheck>,
    span: Span,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Type> {
    match pattern {
        StructuredType::Base(name) if type_params.contains(name) => bindings.get(name).cloned(),
        StructuredType::Tuple(items) => {
            let mut resolved = Vec::with_capacity(items.len());
            for item in items {
                resolved.push(substitute_type(
                    item,
                    type_params,
                    bindings,
                    declared,
                    target_abi,
                    visibility,
                    span,
                    diagnostics,
                )?);
            }
            Some(Type::Tuple(resolved))
        }
        StructuredType::Array(inner, len) => Some(Type::Array(
            Box::new(substitute_type(
                inner,
                type_params,
                bindings,
                declared,
                target_abi,
                visibility,
                span,
                diagnostics,
            )?),
            *len,
        )),
        StructuredType::Option(inner) => Some(Type::Option(Box::new(substitute_type(
            inner,
            type_params,
            bindings,
            declared,
            target_abi,
            visibility,
            span,
            diagnostics,
        )?))),
        StructuredType::Result(ok, err) => Some(Type::Result(
            Box::new(substitute_type(
                ok,
                type_params,
                bindings,
                declared,
                target_abi,
                visibility,
                span,
                diagnostics,
            )?),
            Box::new(substitute_type(
                err,
                type_params,
                bindings,
                declared,
                target_abi,
                visibility,
                span,
                diagnostics,
            )?),
        )),
        StructuredType::Reference(inner) => Some(Type::Reference(Box::new(substitute_type(
            inner,
            type_params,
            bindings,
            declared,
            target_abi,
            visibility,
            span,
            diagnostics,
        )?))),
        other => {
            let spelling = other.display();
            resolve_structured_type(other, declared, 0, span, visibility, diagnostics).or_else(
                || {
                    if target_abi == 2 {
                        Type::parse_expr(&spelling)
                    } else {
                        None
                    }
                },
            )
        }
    }
}
