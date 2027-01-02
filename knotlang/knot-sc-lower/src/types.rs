//! Structural type table construction for Stage A (ABI 2) lowering.

use std::collections::{BTreeMap, BTreeSet};

use knot_diagnostics::{Diagnostic, DiagnosticCode, Span};
use knot_ksir::{KsirExpr, KsirModule, KsirStmt, ksir_hash_hex};
use knot_types::{PrimitiveType, Type};
use lbm_sc_core::{MAX_ARRAY_LEN, MAX_DEPTH, MAX_TYPE_COUNT, ScType, TypeDescriptor};

use crate::Lowerer;

/// Deterministic `TYPE_TABLE` builder with cycle/depth/length checks.
pub(crate) struct TypeRegistry {
    /// Canonical ordered descriptors.
    pub table: Vec<TypeDescriptor>,
    names: BTreeSet<String>,
    /// Named struct/enum descriptors by their source type name.
    named: BTreeMap<String, u32>,
    /// Synthesized `Option<T>` / `Result<T, E>` descriptors by canonical key.
    wrappers: BTreeMap<String, u32>,
    /// Alias descriptors for array element types by canonical key.
    aliases: BTreeMap<String, u32>,
}

impl TypeRegistry {
    pub(crate) fn new() -> Self {
        Self {
            table: Vec::new(),
            names: BTreeSet::new(),
            named: BTreeMap::new(),
            wrappers: BTreeMap::new(),
            aliases: BTreeMap::new(),
        }
    }

    fn unique_name(&mut self, preferred: String) -> String {
        if !self.names.contains(&preferred) {
            self.names.insert(preferred.clone());
            return preferred;
        }
        let mut index = 1usize;
        loop {
            let candidate = format!("{preferred}__{index}");
            if !self.names.contains(&candidate) {
                self.names.insert(candidate.clone());
                return candidate;
            }
            index += 1;
        }
    }

    fn push(&mut self, desc: TypeDescriptor) -> u32 {
        let index = u32::try_from(self.table.len()).expect("type table below MAX_TYPE_COUNT");
        self.table.push(desc);
        index
    }

    pub(crate) fn descriptor(&self, index: u32) -> Option<&TypeDescriptor> {
        usize::try_from(index).ok().and_then(|i| self.table.get(i))
    }

    pub(crate) fn ensure_alias(&mut self, ty: &ScType, key: &str) -> Result<u32, ()> {
        if let Some(index) = self.aliases.get(key) {
            return Ok(*index);
        }
        let name = self.unique_name(format!("Elem_{}", sanitize(key)));
        let index = self.push(TypeDescriptor::Alias {
            name,
            ty: ty.clone(),
        });
        self.aliases.insert(key.to_string(), index);
        Ok(index)
    }

    pub(crate) fn ensure_wrapper(
        &mut self,
        key: &str,
        preferred: String,
        variants: Vec<(String, Option<ScType>)>,
    ) -> u32 {
        if let Some(index) = self.wrappers.get(key) {
            return *index;
        }
        let name = self.unique_name(preferred);
        let index = self.push(TypeDescriptor::Enum { name, variants });
        self.wrappers.insert(key.to_string(), index);
        index
    }
}

pub(crate) fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push('_');
    }
    out
}

impl Lowerer {
    /// Lower a KnotLang `Type` into an executable `ScType`, registering any
    /// named descriptors, wrappers or array element aliases it needs.
    pub(crate) fn lower_type(
        &mut self,
        ty: &Type,
        depth: usize,
        visiting: &mut Vec<String>,
        span: Option<Span>,
    ) -> Result<ScType, ()> {
        if depth > MAX_DEPTH {
            self.reject_type(
                format!(
                    "type {} exceeds maximum Stage A depth ({MAX_DEPTH})",
                    ty.display()
                ),
                span,
            );
            return Err(());
        }
        if self.types.table.len() >= MAX_TYPE_COUNT {
            self.reject_type(
                format!("type table exceeds MAX_TYPE_COUNT ({MAX_TYPE_COUNT})"),
                span,
            );
            return Err(());
        }
        match ty {
            Type::Primitive(primitive) => Ok(match primitive {
                PrimitiveType::Unit => ScType::Unit,
                PrimitiveType::Bool => ScType::Bool,
                PrimitiveType::U64 => ScType::U64,
                PrimitiveType::Bytes => ScType::Bytes,
                other => {
                    self.reject_type(
                        format!(
                            "primitive type {} is not executable in Stage A",
                            other.as_str()
                        ),
                        span,
                    );
                    return Err(());
                }
            }),
            Type::Hash256 => Ok(ScType::Hash256),
            Type::Tuple(items) => {
                if items.len() > 1024 {
                    self.reject_type("tuple arity exceeds 1024", span);
                    return Err(());
                }
                let mut elems = Vec::with_capacity(items.len());
                for item in items {
                    elems.push(self.lower_type(item, depth + 1, visiting, span)?);
                }
                Ok(ScType::Tuple(elems))
            }
            Type::Array(elem, len) => {
                if (*len as u64) > MAX_ARRAY_LEN {
                    self.reject_type(
                        format!("array length {len} exceeds Stage A ceiling ({MAX_ARRAY_LEN})"),
                        span,
                    );
                    return Err(());
                }
                let elem_sc = self.lower_type(elem, depth + 1, visiting, span)?;
                let key = elem.display();
                let elem_index = self.types.ensure_alias(&elem_sc, &key)?;
                let _ = elem_index;
                Ok(ScType::Array(Box::new(elem_sc), *len as u64))
            }
            Type::Struct(struct_ty) => {
                if visiting.contains(&struct_ty.name) {
                    self.reject_type(
                        format!(
                            "recursive struct type `{}` is not supported in Stage A",
                            struct_ty.name
                        ),
                        span,
                    );
                    return Err(());
                }
                if let Some(index) = self.types.named.get(&struct_ty.name) {
                    return Ok(ScType::Struct(*index));
                }
                visiting.push(struct_ty.name.clone());
                let mut fields = Vec::with_capacity(struct_ty.fields.len());
                for (name, field_ty) in &struct_ty.fields {
                    let sc = self.lower_type(field_ty, depth + 1, visiting, span)?;
                    fields.push((name.clone(), sc));
                }
                visiting.pop();
                if fields.len() > 1024 {
                    self.reject_type("struct field count exceeds 1024", span);
                    return Err(());
                }
                let name = self.types.unique_name(struct_ty.name.clone());
                let index = self.types.push(TypeDescriptor::Struct { name, fields });
                self.types.named.insert(struct_ty.name.clone(), index);
                Ok(ScType::Struct(index))
            }
            Type::Enum(enum_ty) => {
                if visiting.contains(&enum_ty.name) {
                    self.reject_type(
                        format!(
                            "recursive enum type `{}` is not supported in Stage A",
                            enum_ty.name
                        ),
                        span,
                    );
                    return Err(());
                }
                if let Some(index) = self.types.named.get(&enum_ty.name) {
                    return Ok(ScType::Enum(*index));
                }
                visiting.push(enum_ty.name.clone());
                let mut variants = Vec::with_capacity(enum_ty.variants.len());
                for (variant_name, payload) in &enum_ty.variants {
                    let sc_payload = match payload.len() {
                        0 => None,
                        1 => Some(self.lower_type(&payload[0], depth + 1, visiting, span)?),
                        _ => {
                            self.reject_type(
                                format!(
                                    "enum variant `{}::{}` has {} payloads; Stage A allows at most one",
                                    enum_ty.name,
                                    variant_name,
                                    payload.len()
                                ),
                                span,
                            );
                            return Err(());
                        }
                    };
                    variants.push((variant_name.clone(), sc_payload));
                }
                visiting.pop();
                if variants.len() > 1024 {
                    self.reject_type("enum variant count exceeds 1024", span);
                    return Err(());
                }
                let name = self.types.unique_name(enum_ty.name.clone());
                let index = self.types.push(TypeDescriptor::Enum { name, variants });
                self.types.named.insert(enum_ty.name.clone(), index);
                Ok(ScType::Enum(index))
            }
            Type::Option(inner) => {
                let payload = self.lower_type(inner, depth + 1, visiting, span)?;
                let key = format!("Option<{}>", inner.display());
                let index = self.types.ensure_wrapper(
                    &key,
                    format!("Option_{}", sanitize(&inner.display())),
                    vec![("None".into(), None), ("Some".into(), Some(payload))],
                );
                Ok(ScType::Enum(index))
            }
            Type::Result(ok, err) => {
                let ok_sc = self.lower_type(ok, depth + 1, visiting, span)?;
                let err_sc = self.lower_type(err, depth + 1, visiting, span)?;
                let key = format!("Result<{},{}>", ok.display(), err.display());
                let index = self.types.ensure_wrapper(
                    &key,
                    format!(
                        "Result_{}_{}",
                        sanitize(&ok.display()),
                        sanitize(&err.display())
                    ),
                    vec![("Ok".into(), Some(ok_sc)), ("Err".into(), Some(err_sc))],
                );
                Ok(ScType::Enum(index))
            }
            other => {
                self.reject_type(
                    format!("type {} is not executable in Stage A", other.display()),
                    span,
                );
                Err(())
            }
        }
    }

    fn reject_type(&mut self, message: impl Into<String>, span: Option<Span>) {
        self.diagnostics
            .push(Diagnostic::error(DiagnosticCode::K301, message, span));
    }

    /// Collect every `Type` occurring in KSIR functions, expressions and
    /// semantic nodes so the emitted `TYPE_TABLE` covers the full module.
    pub(crate) fn collect_types(&mut self) -> Result<(), ()> {
        let ksir = self.ksir.clone();
        let mut visiting = Vec::new();
        for function in &ksir.functions {
            for param in &function.params {
                self.lower_type(&param.ty, 1, &mut visiting, Some(function.span))?;
            }
            for ret in &function.returns {
                self.lower_type(ret, 1, &mut visiting, Some(function.span))?;
            }
            for stmt in &function.body {
                self.collect_stmt_types(stmt, &mut visiting)?;
            }
        }
        for material in &ksir.materials {
            for property in &material.properties {
                self.lower_type(&property.value_type, 1, &mut visiting, Some(material.span))?;
            }
        }
        for symbol in &ksir.symbols {
            for property in &symbol.properties {
                self.lower_type(&property.value_type, 1, &mut visiting, Some(symbol.span))?;
            }
        }
        Ok(())
    }

    fn collect_stmt_types(
        &mut self,
        stmt: &KsirStmt,
        visiting: &mut Vec<String>,
    ) -> Result<(), ()> {
        match stmt {
            KsirStmt::Let {
                ty, value, span, ..
            } => {
                self.lower_type(ty, 1, visiting, Some(*span))?;
                self.collect_expr_types(value, visiting)
            }
            KsirStmt::Return { value, span } => {
                if let Some(expr) = value {
                    self.collect_expr_types(expr, visiting)?;
                }
                let _ = span;
                Ok(())
            }
            KsirStmt::If {
                condition,
                then_body,
                else_body,
                ..
            } => {
                self.collect_expr_types(condition, visiting)?;
                for inner in then_body.iter().chain(else_body.iter()) {
                    self.collect_stmt_types(inner, visiting)?;
                }
                Ok(())
            }
        }
    }

    fn collect_expr_types(
        &mut self,
        expr: &KsirExpr,
        visiting: &mut Vec<String>,
    ) -> Result<(), ()> {
        let span = Some(expr.span());
        self.lower_type(expr.ty(), 1, visiting, span)?;
        match expr {
            KsirExpr::StructPack(_, fields, _, _) => {
                for (_, field) in fields {
                    self.collect_expr_types(field, visiting)?;
                }
            }
            KsirExpr::StructGet(inner, _, _, _)
            | KsirExpr::EnumCase(inner, _, _)
            | KsirExpr::TupleGet(inner, _, _, _)
            | KsirExpr::Hash(inner, _, _) => self.collect_expr_types(inner, visiting)?,
            KsirExpr::EnumMake(_, _, payload, _, _) => {
                if let Some(payload) = payload {
                    self.collect_expr_types(payload, visiting)?;
                }
            }
            KsirExpr::EnumPayload(inner, _, _, _, _) | KsirExpr::Unary { expr: inner, .. } => {
                self.collect_expr_types(inner, visiting)?
            }
            KsirExpr::TuplePack(items, _, _) | KsirExpr::ArrayNew(items, _, _) => {
                for item in items {
                    self.collect_expr_types(item, visiting)?;
                }
            }
            KsirExpr::ArrayGet(items, index, _, _) => {
                self.collect_expr_types(items, visiting)?;
                self.collect_expr_types(index, visiting)?;
            }
            KsirExpr::ArraySet(items, index, value, _, _) => {
                self.collect_expr_types(items, visiting)?;
                self.collect_expr_types(index, visiting)?;
                self.collect_expr_types(value, visiting)?;
            }
            KsirExpr::Binary { lhs, rhs, .. } | KsirExpr::BitOp { lhs, rhs, .. } => {
                self.collect_expr_types(lhs, visiting)?;
                self.collect_expr_types(rhs, visiting)?;
            }
            KsirExpr::CapCall { arg, .. } => self.collect_expr_types(arg, visiting)?,
            KsirExpr::Call { args, .. } | KsirExpr::BytesBuiltin { args, .. } => {
                for arg in args {
                    self.collect_expr_types(arg, visiting)?;
                }
            }
            KsirExpr::Int(_, _, _)
            | KsirExpr::Bool(_, _, _)
            | KsirExpr::Str(_, _, _)
            | KsirExpr::Bytes(_, _, _)
            | KsirExpr::Var(_, _, _) => {}
        }
        Ok(())
    }

    /// Register a structural descriptor representing one three-source semantic
    /// node, returning its `type_table` index for the semantic type registry.
    /// These descriptors are non-executing metadata anchors; they never forge
    /// verified authority.
    pub(crate) fn register_semantic_node(
        &mut self,
        domain: &str,
        node_id: &str,
        fields: Vec<(String, ScType)>,
    ) -> u32 {
        let name = self
            .types
            .unique_name(format!("Semantic_{}_{}", domain, sanitize(node_id)));
        self.types.push(TypeDescriptor::Struct { name, fields })
    }
}

/// Stable hex hash of the KSIR for descriptive non-executing metadata.
pub(crate) fn ksir_fingerprint(ksir: &KsirModule) -> String {
    ksir_hash_hex(ksir)
}
