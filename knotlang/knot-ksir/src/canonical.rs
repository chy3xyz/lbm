//! Deterministic canonicalization and hashing of KSIR modules (§15 Phase 3).

use sha2::{Digest, Sha256};

use crate::{
    BudgetSpec, CapabilitySpec, ConstraintId, HarmonyConstraint, HarmonyRelation, KsirBinaryOp,
    KsirExpr, KsirFunction, KsirHeader, KsirModule, KsirParam, KsirStmt, RelationId,
};
use knot_material::{MaterialNode, MaterialState, Mutability, Provenance};
use knot_meaning::MeaningNode;
use knot_symbol::{RepresentationKind, SymbolNode};
use knot_types::{NodeId, PrimitiveType, SemanticDomain, SemanticType, SemanticTypeId, Type};

pub(super) const KSIR_HASH_DOMAIN: &[u8] = b"KNOT-KSIR-V0.1\n";

struct Writer(Vec<u8>);

impl Writer {
    fn new() -> Self {
        let mut writer = Self(Vec::new());
        writer.raw(KSIR_HASH_DOMAIN);
        writer
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    fn tag(&mut self, tag: &str) {
        self.raw(tag.as_bytes());
        self.raw(b"\n");
    }

    fn u64(&mut self, value: u64) {
        self.raw(&value.to_le_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.raw(&value.to_le_bytes());
    }

    fn str(&mut self, value: &str) {
        self.u64(value.len() as u64);
        self.raw(value.as_bytes());
    }

    fn bytes(&mut self, value: &[u8]) {
        self.u64(value.len() as u64);
        self.raw(value);
    }

    fn opt_str(&mut self, value: &Option<String>) {
        match value {
            Some(text) => {
                self.u32(1);
                self.str(text);
            }
            None => self.u32(0),
        }
    }

    fn opt_u32(&mut self, value: &Option<u32>) {
        match value {
            Some(number) => {
                self.u32(1);
                self.u32(*number);
            }
            None => self.u32(0),
        }
    }

    fn span(&mut self, span: knot_diagnostics::Span) {
        self.u32(span.source_id.0);
        self.u32(span.start);
        self.u32(span.end);
    }

    fn finish(self) -> Vec<u8> {
        self.0
    }
}

fn write_header(w: &mut Writer, header: &KsirHeader) {
    w.tag("header");
    w.str(&header.ksir_version);
    w.str(&header.module_id);
    w.str(&header.source_hash);
    w.u32(header.target_abi.into());
}

fn write_budget(w: &mut Writer, budget: &BudgetSpec) {
    w.tag("budget");
    w.u64(budget.fuel);
    w.u64(budget.memory);
    w.u64(budget.timeout);
    w.u64(budget.input);
    w.u64(budget.output);
    w.u32(budget.capcalls);
}

fn write_capability(w: &mut Writer, capability: &CapabilitySpec) {
    w.tag("capability");
    w.str(&capability.id);
    w.str(&capability.operation);
    w.str(&capability.resource);
    w.u64(capability.quota);
}

fn write_primitive(w: &mut Writer, primitive: PrimitiveType) {
    w.str(primitive.as_str());
}

fn write_type(w: &mut Writer, ty: &Type) {
    w.tag("type");
    match ty {
        Type::Primitive(primitive) => {
            w.u32(0);
            write_primitive(w, *primitive);
        }
        Type::Tuple(fields) => {
            w.u32(1);
            w.u64(fields.len() as u64);
            for field in fields {
                write_type(w, field);
            }
        }
        Type::Array(inner, len) => {
            w.u32(2);
            write_type(w, inner);
            w.u64(*len as u64);
        }
        Type::Vector(inner) => {
            w.u32(3);
            write_type(w, inner);
        }
        Type::Struct(struct_ty) => {
            w.u32(4);
            w.str(&struct_ty.name);
            w.u64(struct_ty.fields.len() as u64);
            for (name, field) in &struct_ty.fields {
                w.str(name);
                write_type(w, field);
            }
        }
        Type::Enum(enum_ty) => {
            w.u32(5);
            w.str(&enum_ty.name);
            w.u64(enum_ty.variants.len() as u64);
            for (name, payload) in &enum_ty.variants {
                w.str(name);
                w.u64(payload.len() as u64);
                for item in payload {
                    write_type(w, item);
                }
            }
        }
        Type::Option(inner) => {
            w.u32(6);
            write_type(w, inner);
        }
        Type::Result(ok, err) => {
            w.u32(7);
            write_type(w, ok);
            write_type(w, err);
        }
        Type::Function(func) => {
            w.u32(8);
            w.u64(func.params.len() as u64);
            for param in &func.params {
                write_type(w, param);
            }
            write_type(w, &func.returns);
        }
        Type::Reference(inner) => {
            w.u32(9);
            write_type(w, inner);
        }
        Type::Capability(cap) => {
            w.u32(10);
            w.str(&cap.operation);
            w.str(&cap.resource);
        }
        Type::Semantic(SemanticType { domain, type_id }) => {
            w.u32(11);
            let domain_code = match domain {
                SemanticDomain::Material => 0u32,
                SemanticDomain::Symbol => 1,
                SemanticDomain::Meaning => 2,
            };
            w.u32(domain_code);
            w.str(&type_id.0);
        }
        Type::Hash256 => w.u32(12),
    }
}

fn write_material(w: &mut Writer, node: &MaterialNode) {
    w.tag("material");
    w.str(&node.id.0);
    w.str(&node.type_id.0);
    w.span(node.span);
    w.u64(node.effects);
    w.u64(node.properties.len() as u64);
    for property in &node.properties {
        w.str(&property.property_id);
        write_type(w, &property.value_type);
        let mutability = match property.mutability {
            Mutability::Immutable => 0u32,
            Mutability::Mutable => 1,
        };
        w.u32(mutability);
    }
    match &node.state {
        MaterialState::Undeclared => w.u32(0),
        MaterialState::Declared(name) => {
            w.u32(1);
            w.str(name);
        }
    }
    match &node.provenance {
        None => w.u32(0),
        Some(Provenance {
            source,
            description,
        }) => {
            w.u32(1);
            w.str(source);
            w.str(description);
        }
    }
}

fn write_symbol(w: &mut Writer, node: &SymbolNode) {
    w.tag("symbol");
    w.str(&node.id.0);
    w.str(&node.type_id.0);
    w.span(node.span);
    match &node.representation {
        RepresentationKind::Scalar => w.str("Scalar"),
        RepresentationKind::Vector => w.str("Vector"),
        RepresentationKind::Matrix => w.str("Matrix"),
        RepresentationKind::Tensor => w.str("Tensor"),
        RepresentationKind::Graph => w.str("Graph"),
        RepresentationKind::Text => w.str("Text"),
        RepresentationKind::Image => w.str("Image"),
        RepresentationKind::Audio => w.str("Audio"),
        RepresentationKind::StructuredData => w.str("StructuredData"),
        RepresentationKind::Custom(name) => {
            w.str("Custom");
            w.str(name);
        }
    }
    match &node.source {
        None => w.u32(0),
        Some(id) => {
            w.u32(1);
            w.str(&id.0);
        }
    }
    w.u64(node.properties.len() as u64);
    for property in &node.properties {
        w.str(&property.property_id);
        write_type(w, &property.value_type);
    }
}

fn write_meaning(w: &mut Writer, node: &MeaningNode) {
    w.tag("meaning");
    w.str(&node.id.0);
    w.str(&node.type_id.0);
    w.span(node.span);
    w.str(&node.intent.goal.description);
    w.str(&node.intent.scope.target.0);
    w.u32(node.intent.priority.0);
    w.str(node.authority.as_str());
    w.u64(node.conditions.len() as u64);
    for condition in &node.conditions {
        w.str(&condition.description);
    }
    w.u64(node.evidence_policy.allowed_effects);
    match node.evidence_policy.require_runtime_check {
        true => w.u32(1),
        false => w.u32(0),
    }
}

fn write_relation(w: &mut Writer, relation: &HarmonyRelation) {
    w.tag("relation");
    w.str(&relation.id.0);
    w.str(&relation.source.0);
    w.str(&relation.target.0);
    w.str(relation.kind.as_str());
    w.str(&relation.mapping.rule);
    match relation.mapping.declared {
        true => w.u32(1),
        false => w.u32(0),
    }
    w.u64(relation.constraints.len() as u64);
    for id in &relation.constraints {
        w.str(&id.0);
    }
    w.span(relation.span);
}

fn write_constraint(w: &mut Writer, constraint: &HarmonyConstraint) {
    w.tag("constraint");
    w.str(&constraint.id.0);
    w.str(&constraint.subject.0);
    w.u64(constraint.required_effect);
    w.opt_u32(&constraint.required_capability);
    w.opt_str(&constraint.condition);
    match constraint.mandatory {
        true => w.u32(1),
        false => w.u32(0),
    }
    w.u64(constraint.evidence_policy);
    w.span(constraint.span);
}

fn write_expr(w: &mut Writer, expr: &KsirExpr) {
    w.tag("expr");
    match expr {
        KsirExpr::Int(value, ty, span) => {
            w.u32(0);
            w.u64(*value);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Bool(value, ty, span) => {
            w.u32(1);
            w.u32(u32::from(*value));
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Str(value, ty, span) => {
            w.u32(2);
            w.str(value);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Bytes(value, ty, span) => {
            w.u32(3);
            w.bytes(value);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Var(name, ty, span) => {
            w.u32(4);
            w.str(name);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Binary {
            op,
            lhs,
            rhs,
            ty,
            span,
        } => {
            w.u32(5);
            let op_code = match op {
                KsirBinaryOp::Add => 0u32,
                KsirBinaryOp::Sub => 1,
                KsirBinaryOp::Mul => 2,
                KsirBinaryOp::Div => 3,
                KsirBinaryOp::Eq => 4,
                KsirBinaryOp::Lt => 5,
            };
            w.u32(op_code);
            write_expr(w, lhs);
            write_expr(w, rhs);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Hash(inner, ty, span) => {
            w.u32(6);
            write_expr(w, inner);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::CapCall {
            index,
            arg,
            ty,
            span,
        } => {
            w.u32(7);
            w.u32(*index);
            write_expr(w, arg);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Call {
            name,
            args,
            ty,
            span,
        } => {
            w.u32(8);
            w.str(name);
            w.u64(args.len() as u64);
            for arg in args {
                write_expr(w, arg);
            }
            write_type(w, ty);
            w.span(*span);
        }
    }
}

fn write_stmt(w: &mut Writer, stmt: &KsirStmt) {
    w.tag("stmt");
    match stmt {
        KsirStmt::Let {
            name,
            ty,
            value,
            span,
        } => {
            w.u32(0);
            w.str(name);
            write_type(w, ty);
            write_expr(w, value);
            w.span(*span);
        }
        KsirStmt::Return { value, span } => {
            w.u32(1);
            match value {
                Some(expr) => {
                    w.u32(1);
                    write_expr(w, expr);
                }
                None => w.u32(0),
            }
            w.span(*span);
        }
        KsirStmt::If {
            condition,
            then_body,
            else_body,
            span,
        } => {
            w.u32(2);
            write_expr(w, condition);
            w.u64(then_body.len() as u64);
            for item in then_body {
                write_stmt(w, item);
            }
            w.u64(else_body.len() as u64);
            for item in else_body {
                write_stmt(w, item);
            }
            w.span(*span);
        }
    }
}

fn write_function(w: &mut Writer, function: &KsirFunction) {
    w.tag("function");
    w.u32(function.id.0);
    w.str(&function.name);
    w.u64(function.effects);
    w.span(function.span);
    w.u64(function.params.len() as u64);
    for KsirParam { name, ty } in &function.params {
        w.str(name);
        write_type(w, ty);
    }
    w.u64(function.returns.len() as u64);
    for ty in &function.returns {
        write_type(w, ty);
    }
    w.u64(function.body.len() as u64);
    for stmt in &function.body {
        write_stmt(w, stmt);
    }
}

/// Produce deterministic canonical bytes for a KSIR module.
pub fn canonical_bytes(module: &KsirModule) -> Vec<u8> {
    let mut w = Writer::new();
    write_header(&mut w, &module.header);
    w.u64(module.effects);
    write_budget(&mut w, &module.budget);
    w.u64(module.capabilities.len() as u64);
    for capability in &module.capabilities {
        write_capability(&mut w, capability);
    }
    w.u64(module.materials.len() as u64);
    for node in &module.materials {
        write_material(&mut w, node);
    }
    w.u64(module.symbols.len() as u64);
    for node in &module.symbols {
        write_symbol(&mut w, node);
    }
    w.u64(module.meanings.len() as u64);
    for node in &module.meanings {
        write_meaning(&mut w, node);
    }
    w.u64(module.relations.len() as u64);
    for relation in &module.relations {
        write_relation(&mut w, relation);
    }
    w.u64(module.constraints.len() as u64);
    for constraint in &module.constraints {
        write_constraint(&mut w, constraint);
    }
    w.u64(module.functions.len() as u64);
    for function in &module.functions {
        write_function(&mut w, function);
    }
    w.finish()
}

/// SHA-256 hash of the canonical KSIR bytes.
pub fn ksir_hash(module: &KsirModule) -> [u8; 32] {
    let digest = Sha256::digest(canonical_bytes(module));
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Lower-case hexadecimal representation of [`ksir_hash`].
pub fn ksir_hash_hex(module: &KsirModule) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(64);
    for byte in ksir_hash(module) {
        text.push(HEX[(byte >> 4) as usize] as char);
        text.push(HEX[(byte & 0x0f) as usize] as char);
    }
    text
}

/// Convenience constructors used by semantic construction passes.
pub fn relation_id(index: usize) -> RelationId {
    RelationId(format!("rel.{index}"))
}

/// Convenience constructor for constraint ids.
pub fn constraint_id(index: usize) -> ConstraintId {
    ConstraintId(format!("constraint.{index}"))
}

/// Convenience constructor for node ids.
pub fn node_id(name: &str) -> NodeId {
    NodeId(name.to_string())
}

/// Convenience constructor for semantic type ids.
pub fn semantic_type_id(name: &str) -> SemanticTypeId {
    SemanticTypeId(name.to_string())
}
