//! Fail-closed decoding of canonical KSIR bytes (§15 Phase 3).
//!
//! The decoder mirrors [`crate::canonical_bytes`] exactly. Untrusted bytes are
//! bounded in size, item count and recursion depth before any allocation, and
//! every tag, discriminant, version, span and trailing byte is checked.

use std::fmt;

use knot_diagnostics::Span;
use knot_material::{MaterialNode, MaterialProperty, MaterialState, Mutability, Provenance};
use knot_meaning::{
    EvidencePolicy, Goal, Intent, IntentScope, MeaningAuthority, MeaningCondition, MeaningNode,
    Priority,
};
use knot_source::SourceId;
use knot_symbol::{RepresentationKind, SymbolNode, SymbolProperty};
use knot_types::{
    CapabilityType, EnumType, FunctionType, NodeId, PrimitiveType, SemanticDomain, SemanticType,
    SemanticTypeId, StructType, Type,
};

use crate::{
    BudgetSpec, CapabilitySpec, ConstraintId, HarmonyConstraint, HarmonyRelation,
    HarmonyRelationKind, KsirExpr, KsirFunction, KsirHeader, KsirModule, KsirParam, KsirStmt,
    MappingDefinition, RelationId,
};

use crate::canonical::{
    KSIR_HASH_DOMAIN, binary_op_from_code, bit_op_from_code, bytes_builtin_from_code,
    representation_from_label, table, unary_op_from_code,
};

/// Maximum accepted canonical KSIR byte length.
const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum accepted number of entries in any KSIR sequence.
const MAX_ITEMS: usize = 10_000;
/// Maximum accepted length of one string or byte-slice field.
const MAX_FIELD_BYTES: usize = 64 * 1024;
/// Maximum accepted nesting depth of types, expressions and statements.
const MAX_DEPTH: usize = 64;

/// Error returned when canonical KSIR bytes cannot be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KsirDecodeError {
    /// Byte offset where decoding failed.
    pub offset: usize,
    /// Reason for rejection.
    pub message: String,
}

impl fmt::Display for KsirDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "KSIR decode error at byte {}: {}",
            self.offset, self.message
        )
    }
}

impl std::error::Error for KsirDecodeError {}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, KsirDecodeError> {
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(KsirDecodeError {
                offset: 0,
                message: format!("input exceeds {MAX_INPUT_BYTES} bytes"),
            });
        }
        if !bytes.starts_with(KSIR_HASH_DOMAIN) {
            return Err(KsirDecodeError {
                offset: 0,
                message: "missing KSIR domain prefix".into(),
            });
        }
        Ok(Self {
            bytes,
            pos: KSIR_HASH_DOMAIN.len(),
        })
    }

    fn fail(&self, message: impl Into<String>) -> KsirDecodeError {
        KsirDecodeError {
            offset: self.pos,
            message: message.into(),
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], KsirDecodeError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| self.fail("length overflow"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| self.fail("unexpected end of input"))?;
        self.pos = end;
        Ok(slice)
    }

    fn tag(&mut self, expected: &str) -> Result<(), KsirDecodeError> {
        let bytes = expected.as_bytes();
        let actual = self.take(bytes.len() + 1)?;
        if &actual[..bytes.len()] != bytes || actual[bytes.len()] != b'\n' {
            return Err(self.fail(format!("expected tag `{expected}`")));
        }
        Ok(())
    }

    fn u64(&mut self) -> Result<u64, KsirDecodeError> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("exact 8 bytes");
        Ok(u64::from_le_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, KsirDecodeError> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("exact 4 bytes");
        Ok(u32::from_le_bytes(bytes))
    }

    fn u8(&mut self) -> Result<u8, KsirDecodeError> {
        Ok(self.take(1)?[0])
    }

    fn field_len(&mut self) -> Result<usize, KsirDecodeError> {
        let len = self.u64()?;
        usize::try_from(len)
            .ok()
            .filter(|value| *value <= MAX_FIELD_BYTES)
            .ok_or_else(|| self.fail("field length exceeds limit"))
    }

    fn str(&mut self) -> Result<String, KsirDecodeError> {
        let len = self.field_len()?;
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| self.fail("invalid UTF-8 in string field"))
    }

    fn bytes(&mut self) -> Result<Vec<u8>, KsirDecodeError> {
        let len = self.field_len()?;
        Ok(self.take(len)?.to_vec())
    }

    fn opt_str(&mut self) -> Result<Option<String>, KsirDecodeError> {
        match self.bool_u32()? {
            false => Ok(None),
            true => Ok(Some(self.str()?)),
        }
    }

    fn opt_u32(&mut self) -> Result<Option<u32>, KsirDecodeError> {
        match self.bool_u32()? {
            false => Ok(None),
            true => Ok(Some(self.u32()?)),
        }
    }

    fn bool_u32(&mut self) -> Result<bool, KsirDecodeError> {
        match self.u32()? {
            table::boolean::FALSE => Ok(false),
            table::boolean::TRUE => Ok(true),
            other => Err(self.fail(format!("invalid boolean discriminant {other}"))),
        }
    }

    fn span(&mut self) -> Result<Span, KsirDecodeError> {
        let source_id = SourceId(self.u32()?);
        let start = self.u32()?;
        let end = self.u32()?;
        if start > end {
            return Err(self.fail(format!("span start {start} exceeds span end {end}")));
        }
        Ok(Span {
            source_id,
            start,
            end,
        })
    }

    fn count(&mut self) -> Result<usize, KsirDecodeError> {
        let count = self.u64()?;
        usize::try_from(count)
            .ok()
            .filter(|value| *value <= MAX_ITEMS)
            .ok_or_else(|| self.fail("sequence length exceeds limit"))
    }

    fn depth(depth: usize) -> Result<(), KsirDecodeError> {
        if depth > MAX_DEPTH {
            return Err(KsirDecodeError {
                offset: 0,
                message: "recursion depth exceeds limit".into(),
            });
        }
        Ok(())
    }
}

fn read_primitive(reader: &mut Reader<'_>) -> Result<PrimitiveType, KsirDecodeError> {
    let name = reader.str()?;
    Ok(match name.as_str() {
        table::primitive::UNIT => PrimitiveType::Unit,
        table::primitive::BOOL => PrimitiveType::Bool,
        table::primitive::I8 => PrimitiveType::I8,
        table::primitive::I16 => PrimitiveType::I16,
        table::primitive::I32 => PrimitiveType::I32,
        table::primitive::I64 => PrimitiveType::I64,
        table::primitive::U8 => PrimitiveType::U8,
        table::primitive::U16 => PrimitiveType::U16,
        table::primitive::U32 => PrimitiveType::U32,
        table::primitive::U64 => PrimitiveType::U64,
        table::primitive::F32 => PrimitiveType::F32,
        table::primitive::F64 => PrimitiveType::F64,
        table::primitive::STRING => PrimitiveType::String,
        table::primitive::BYTES => PrimitiveType::Bytes,
        other => return Err(reader.fail(format!("unknown primitive type `{other}`"))),
    })
}

fn read_type(reader: &mut Reader<'_>, depth: usize) -> Result<Type, KsirDecodeError> {
    Reader::depth(depth)?;
    reader.tag(table::tag::TYPE)?;
    let next = depth + 1;
    Ok(match reader.u32()? {
        table::type_discriminant::PRIMITIVE => Type::Primitive(read_primitive(reader)?),
        table::type_discriminant::TUPLE => {
            let count = reader.count()?;
            let mut fields = Vec::with_capacity(count);
            for _ in 0..count {
                fields.push(read_type(reader, next)?);
            }
            Type::Tuple(fields)
        }
        table::type_discriminant::ARRAY => {
            let inner = read_type(reader, next)?;
            let len = usize::try_from(reader.u64()?)
                .map_err(|_| reader.fail("array length exceeds usize"))?;
            Type::Array(Box::new(inner), len)
        }
        table::type_discriminant::VECTOR => Type::Vector(Box::new(read_type(reader, next)?)),
        table::type_discriminant::STRUCT => {
            let name = reader.str()?;
            let count = reader.count()?;
            let mut fields = Vec::with_capacity(count);
            for _ in 0..count {
                let field_name = reader.str()?;
                let field_type = read_type(reader, next)?;
                fields.push((field_name, field_type));
            }
            Type::Struct(StructType { name, fields })
        }
        table::type_discriminant::ENUM => {
            let name = reader.str()?;
            let count = reader.count()?;
            let mut variants = Vec::with_capacity(count);
            for _ in 0..count {
                let variant_name = reader.str()?;
                let payload_count = reader.count()?;
                let mut payload = Vec::with_capacity(payload_count);
                for _ in 0..payload_count {
                    payload.push(read_type(reader, next)?);
                }
                variants.push((variant_name, payload));
            }
            Type::Enum(EnumType { name, variants })
        }
        table::type_discriminant::OPTION => Type::Option(Box::new(read_type(reader, next)?)),
        table::type_discriminant::RESULT => {
            let ok = read_type(reader, next)?;
            let err = read_type(reader, next)?;
            Type::Result(Box::new(ok), Box::new(err))
        }
        table::type_discriminant::FUNCTION => {
            let count = reader.count()?;
            let mut params = Vec::with_capacity(count);
            for _ in 0..count {
                params.push(read_type(reader, next)?);
            }
            let returns = read_type(reader, next)?;
            Type::Function(FunctionType {
                params,
                returns: Box::new(returns),
            })
        }
        table::type_discriminant::REFERENCE => Type::Reference(Box::new(read_type(reader, next)?)),
        table::type_discriminant::CAPABILITY => {
            let operation = reader.str()?;
            let resource = reader.str()?;
            Type::Capability(CapabilityType {
                operation,
                resource,
            })
        }
        table::type_discriminant::SEMANTIC => {
            let domain = match reader.u32()? {
                table::semantic_domain::MATERIAL => SemanticDomain::Material,
                table::semantic_domain::SYMBOL => SemanticDomain::Symbol,
                table::semantic_domain::MEANING => SemanticDomain::Meaning,
                other => return Err(reader.fail(format!("unknown semantic domain {other}"))),
            };
            let type_id = SemanticTypeId(reader.str()?);
            Type::Semantic(SemanticType { domain, type_id })
        }
        table::type_discriminant::HASH256 => Type::Hash256,
        other => return Err(reader.fail(format!("unknown type discriminant {other}"))),
    })
}

fn read_header(reader: &mut Reader<'_>) -> Result<KsirHeader, KsirDecodeError> {
    reader.tag(table::tag::HEADER)?;
    let ksir_version = reader.str()?;
    if ksir_version != crate::KSIR_VERSION {
        return Err(reader.fail(format!(
            "unsupported KSIR version `{ksir_version}` (expected `{}`)",
            crate::KSIR_VERSION
        )));
    }
    let module_id = reader.str()?;
    let source_hash = reader.str()?;
    let target_abi =
        u16::try_from(reader.u32()?).map_err(|_| reader.fail("target ABI exceeds u16"))?;
    Ok(KsirHeader {
        ksir_version,
        module_id,
        source_hash,
        target_abi,
    })
}

fn read_budget(reader: &mut Reader<'_>) -> Result<BudgetSpec, KsirDecodeError> {
    reader.tag(table::tag::BUDGET)?;
    Ok(BudgetSpec {
        fuel: reader.u64()?,
        memory: reader.u64()?,
        timeout: reader.u64()?,
        input: reader.u64()?,
        output: reader.u64()?,
        capcalls: reader.u32()?,
    })
}

fn read_capability(reader: &mut Reader<'_>) -> Result<CapabilitySpec, KsirDecodeError> {
    reader.tag(table::tag::CAPABILITY)?;
    let id = reader.str()?;
    let operation = reader.str()?;
    let resource = reader.str()?;
    let quota = reader.u64()?;
    let scope = reader.str()?;
    let expiry = reader.u64()?;
    let delegation_policy = reader.u8()?;
    if delegation_policy > table::capability::MAX_DELEGATION_POLICY {
        return Err(reader.fail(format!(
            "delegation_policy {delegation_policy} exceeds 0x{:02X}",
            table::capability::MAX_DELEGATION_POLICY
        )));
    }
    let revocation_id = reader.str()?;
    let authorization_source = reader.str()?;
    Ok(CapabilitySpec {
        id,
        operation,
        resource,
        quota,
        scope,
        expiry,
        delegation_policy,
        revocation_id,
        authorization_source,
    })
}

fn read_material(reader: &mut Reader<'_>) -> Result<MaterialNode, KsirDecodeError> {
    reader.tag(table::tag::MATERIAL)?;
    let id = NodeId(reader.str()?);
    let type_id = SemanticTypeId(reader.str()?);
    let span = reader.span()?;
    let effects = reader.u64()?;
    let count = reader.count()?;
    let mut properties = Vec::with_capacity(count);
    for _ in 0..count {
        let property_id = reader.str()?;
        let value_type = read_type(reader, 0)?;
        let mutability = match reader.u32()? {
            table::mutability::IMMUTABLE => Mutability::Immutable,
            table::mutability::MUTABLE => Mutability::Mutable,
            other => return Err(reader.fail(format!("unknown mutability {other}"))),
        };
        properties.push(MaterialProperty {
            property_id,
            value_type,
            mutability,
        });
    }
    let state = match reader.u32()? {
        table::material_state::UNDECLARED => MaterialState::Undeclared,
        table::material_state::DECLARED => MaterialState::Declared(reader.str()?),
        other => return Err(reader.fail(format!("unknown material state {other}"))),
    };
    let provenance = match reader.u32()? {
        table::provenance::NONE => None,
        table::provenance::SOME => Some(Provenance {
            source: reader.str()?,
            description: reader.str()?,
        }),
        other => return Err(reader.fail(format!("unknown provenance tag {other}"))),
    };
    Ok(MaterialNode {
        id,
        type_id,
        properties,
        state,
        provenance,
        effects,
        span,
    })
}

fn read_symbol(reader: &mut Reader<'_>) -> Result<SymbolNode, KsirDecodeError> {
    reader.tag(table::tag::SYMBOL)?;
    let id = NodeId(reader.str()?);
    let type_id = SemanticTypeId(reader.str()?);
    let span = reader.span()?;
    let kind_name = reader.str()?;
    // Only the explicit `Custom` tag carries a trailing custom name. Any other
    // unknown label must be rejected so `encode(decode(b)) == b` is preserved.
    let representation = if kind_name.as_str() == table::representation::CUSTOM {
        RepresentationKind::Custom(reader.str()?)
    } else {
        representation_from_label(&kind_name)
            .ok_or_else(|| reader.fail(format!("invalid representation `{kind_name}`")))?
    };
    let source = match reader.u32()? {
        table::symbol_source::NONE => None,
        table::symbol_source::SOME => Some(NodeId(reader.str()?)),
        other => return Err(reader.fail(format!("unknown symbol source tag {other}"))),
    };
    let count = reader.count()?;
    let mut properties = Vec::with_capacity(count);
    for _ in 0..count {
        properties.push(SymbolProperty {
            property_id: reader.str()?,
            value_type: read_type(reader, 0)?,
        });
    }
    Ok(SymbolNode {
        id,
        type_id,
        representation,
        source,
        properties,
        span,
    })
}

fn read_meaning(reader: &mut Reader<'_>) -> Result<MeaningNode, KsirDecodeError> {
    reader.tag(table::tag::MEANING)?;
    let id = NodeId(reader.str()?);
    let type_id = SemanticTypeId(reader.str()?);
    let span = reader.span()?;
    let goal = Goal {
        description: reader.str()?,
    };
    let scope = IntentScope {
        target: NodeId(reader.str()?),
    };
    let priority = Priority(reader.u32()?);
    let authority_name = reader.str()?;
    let authority = match authority_name.as_str() {
        table::authority::DECLARED => MeaningAuthority::Declared,
        table::authority::DERIVED => MeaningAuthority::Derived,
        table::authority::AUTHORIZED => MeaningAuthority::Authorized,
        table::authority::VERIFIED => MeaningAuthority::Verified,
        other => return Err(reader.fail(format!("unknown authority `{other}`"))),
    };
    let condition_count = reader.count()?;
    let mut conditions = Vec::with_capacity(condition_count);
    for _ in 0..condition_count {
        conditions.push(MeaningCondition {
            description: reader.str()?,
        });
    }
    let evidence_policy = EvidencePolicy {
        allowed_effects: reader.u64()?,
        require_runtime_check: reader.bool_u32()?,
    };
    Ok(MeaningNode {
        id,
        type_id,
        intent: Intent {
            goal,
            scope,
            priority,
        },
        conditions,
        authority,
        evidence_policy,
        span,
    })
}

fn read_relation(reader: &mut Reader<'_>) -> Result<HarmonyRelation, KsirDecodeError> {
    reader.tag(table::tag::RELATION)?;
    let id = RelationId(reader.str()?);
    let source = NodeId(reader.str()?);
    let target = NodeId(reader.str()?);
    let kind_name = reader.str()?;
    let kind = match kind_name.as_str() {
        table::relation_kind::MATERIAL_SYMBOL => HarmonyRelationKind::MaterialSymbol,
        table::relation_kind::SYMBOL_MEANING => HarmonyRelationKind::SymbolMeaning,
        table::relation_kind::MATERIAL_MEANING => HarmonyRelationKind::MaterialMeaning,
        table::relation_kind::CROSS_SOURCE => HarmonyRelationKind::CrossSource,
        other => return Err(reader.fail(format!("unknown relation kind `{other}`"))),
    };
    let rule = reader.str()?;
    let declared = reader.bool_u32()?;
    let count = reader.count()?;
    let mut constraints = Vec::with_capacity(count);
    for _ in 0..count {
        constraints.push(ConstraintId(reader.str()?));
    }
    let span = reader.span()?;
    Ok(HarmonyRelation {
        id,
        source,
        target,
        kind,
        mapping: MappingDefinition { rule, declared },
        constraints,
        span,
    })
}

fn read_constraint(reader: &mut Reader<'_>) -> Result<HarmonyConstraint, KsirDecodeError> {
    reader.tag(table::tag::CONSTRAINT)?;
    Ok(HarmonyConstraint {
        id: ConstraintId(reader.str()?),
        subject: NodeId(reader.str()?),
        required_effect: reader.u64()?,
        required_capability: reader.opt_u32()?,
        condition: reader.opt_str()?,
        mandatory: reader.bool_u32()?,
        evidence_policy: reader.u64()?,
        span: reader.span()?,
    })
}

fn read_expr(reader: &mut Reader<'_>, depth: usize) -> Result<KsirExpr, KsirDecodeError> {
    Reader::depth(depth)?;
    reader.tag(table::tag::EXPR)?;
    let next = depth + 1;
    Ok(match reader.u32()? {
        table::expr::INT => KsirExpr::Int(reader.u64()?, read_type(reader, 0)?, reader.span()?),
        table::expr::BOOL => {
            KsirExpr::Bool(reader.bool_u32()?, read_type(reader, 0)?, reader.span()?)
        }
        table::expr::STR => KsirExpr::Str(reader.str()?, read_type(reader, 0)?, reader.span()?),
        table::expr::BYTES => {
            KsirExpr::Bytes(reader.bytes()?, read_type(reader, 0)?, reader.span()?)
        }
        table::expr::VAR => KsirExpr::Var(reader.str()?, read_type(reader, 0)?, reader.span()?),
        table::expr::UNARY => {
            let code = reader.u32()?;
            let op = unary_op_from_code(code)
                .ok_or_else(|| reader.fail(format!("unknown unary op {code}")))?;
            let expr = Box::new(read_expr(reader, next)?);
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::Unary { op, expr, ty, span }
        }
        table::expr::BINARY => {
            let code = reader.u32()?;
            let op = binary_op_from_code(code)
                .ok_or_else(|| reader.fail(format!("unknown binary op {code}")))?;
            let lhs = Box::new(read_expr(reader, next)?);
            let rhs = Box::new(read_expr(reader, next)?);
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::Binary {
                op,
                lhs,
                rhs,
                ty,
                span,
            }
        }
        table::expr::HASH => KsirExpr::Hash(
            Box::new(read_expr(reader, next)?),
            read_type(reader, 0)?,
            reader.span()?,
        ),
        table::expr::CAP_CALL => {
            let index = reader.u32()?;
            let arg = Box::new(read_expr(reader, next)?);
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::CapCall {
                index,
                arg,
                ty,
                span,
            }
        }
        table::expr::CALL => {
            let name = reader.str()?;
            let count = reader.count()?;
            let mut args = Vec::with_capacity(count);
            for _ in 0..count {
                args.push(read_expr(reader, next)?);
            }
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::Call {
                name,
                args,
                ty,
                span,
            }
        }
        table::expr::STRUCT_PACK => {
            let name = reader.str()?;
            let count = reader.count()?;
            let mut fields = Vec::with_capacity(count);
            for _ in 0..count {
                let field_name = reader.str()?;
                let expr = read_expr(reader, next)?;
                fields.push((field_name, expr));
            }
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::StructPack(name, fields, ty, span)
        }
        table::expr::STRUCT_GET => {
            let expr = Box::new(read_expr(reader, next)?);
            let field = reader.str()?;
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::StructGet(expr, field, ty, span)
        }
        table::expr::ENUM_MAKE => {
            let name = reader.str()?;
            let variant = reader.str()?;
            let payload = if reader.bool_u32()? {
                Some(Box::new(read_expr(reader, next)?))
            } else {
                None
            };
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::EnumMake(name, variant, payload, ty, span)
        }
        table::expr::ENUM_CASE => {
            let expr = Box::new(read_expr(reader, next)?);
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::EnumCase(expr, ty, span)
        }
        table::expr::ENUM_PAYLOAD => {
            let expr = Box::new(read_expr(reader, next)?);
            let name = reader.str()?;
            let variant = reader.str()?;
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::EnumPayload(expr, name, variant, ty, span)
        }
        table::expr::TUPLE_PACK => {
            let count = reader.count()?;
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(read_expr(reader, next)?);
            }
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::TuplePack(items, ty, span)
        }
        table::expr::TUPLE_GET => {
            let expr = Box::new(read_expr(reader, next)?);
            let index = reader.u32()?;
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::TupleGet(expr, index, ty, span)
        }
        table::expr::ARRAY_NEW => {
            let count = reader.count()?;
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(read_expr(reader, next)?);
            }
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::ArrayNew(items, ty, span)
        }
        table::expr::ARRAY_GET => {
            let array = Box::new(read_expr(reader, next)?);
            let index = Box::new(read_expr(reader, next)?);
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::ArrayGet(array, index, ty, span)
        }
        table::expr::ARRAY_SET => {
            let array = Box::new(read_expr(reader, next)?);
            let index = Box::new(read_expr(reader, next)?);
            let value = Box::new(read_expr(reader, next)?);
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::ArraySet(array, index, value, ty, span)
        }
        table::expr::BIT_OP => {
            let code = reader.u32()?;
            let op = bit_op_from_code(code)
                .ok_or_else(|| reader.fail(format!("unknown bit op {code}")))?;
            let lhs = Box::new(read_expr(reader, next)?);
            let rhs = Box::new(read_expr(reader, next)?);
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::BitOp {
                op,
                lhs,
                rhs,
                ty,
                span,
            }
        }
        table::expr::BYTES_BUILTIN => {
            let code = reader.u32()?;
            let op = bytes_builtin_from_code(code)
                .ok_or_else(|| reader.fail(format!("unknown bytes builtin {code}")))?;
            let count = reader.count()?;
            let mut args = Vec::with_capacity(count);
            for _ in 0..count {
                args.push(read_expr(reader, next)?);
            }
            let ty = read_type(reader, 0)?;
            let span = reader.span()?;
            KsirExpr::BytesBuiltin { op, args, ty, span }
        }
        other => return Err(reader.fail(format!("unknown expression discriminant {other}"))),
    })
}

fn read_stmt(reader: &mut Reader<'_>, depth: usize) -> Result<KsirStmt, KsirDecodeError> {
    Reader::depth(depth)?;
    reader.tag(table::tag::STMT)?;
    let next = depth + 1;
    Ok(match reader.u32()? {
        table::stmt::LET => KsirStmt::Let {
            name: reader.str()?,
            ty: read_type(reader, 0)?,
            value: read_expr(reader, next)?,
            span: reader.span()?,
        },
        table::stmt::RETURN => {
            let has_value = reader.bool_u32()?;
            let value = if has_value {
                Some(read_expr(reader, next)?)
            } else {
                None
            };
            KsirStmt::Return {
                value,
                span: reader.span()?,
            }
        }
        table::stmt::IF => {
            let condition = read_expr(reader, next)?;
            let then_count = reader.count()?;
            let mut then_body = Vec::with_capacity(then_count);
            for _ in 0..then_count {
                then_body.push(read_stmt(reader, next)?);
            }
            let else_count = reader.count()?;
            let mut else_body = Vec::with_capacity(else_count);
            for _ in 0..else_count {
                else_body.push(read_stmt(reader, next)?);
            }
            KsirStmt::If {
                condition,
                then_body,
                else_body,
                span: reader.span()?,
            }
        }
        other => return Err(reader.fail(format!("unknown statement discriminant {other}"))),
    })
}

fn read_function(reader: &mut Reader<'_>) -> Result<KsirFunction, KsirDecodeError> {
    reader.tag(table::tag::FUNCTION)?;
    let id = crate::FunctionId(reader.u32()?);
    let name = reader.str()?;
    let effects = reader.u64()?;
    let span = reader.span()?;
    let param_count = reader.count()?;
    let mut params = Vec::with_capacity(param_count);
    for _ in 0..param_count {
        params.push(KsirParam {
            name: reader.str()?,
            ty: read_type(reader, 0)?,
        });
    }
    let return_count = reader.count()?;
    let mut returns = Vec::with_capacity(return_count);
    for _ in 0..return_count {
        returns.push(read_type(reader, 0)?);
    }
    let body_count = reader.count()?;
    let mut body = Vec::with_capacity(body_count);
    for _ in 0..body_count {
        body.push(read_stmt(reader, 0)?);
    }
    Ok(KsirFunction {
        id,
        name,
        params,
        returns,
        effects,
        body,
        span,
    })
}

/// Decode canonical KSIR bytes produced by [`crate::canonical_bytes`].
///
/// Fails closed on malformed domain prefix, KSIR version, tags, discriminants,
/// reversed spans, invalid representations, UTF-8, out-of-range lengths,
/// trailing bytes or excessive nesting.
pub fn from_canonical_bytes(bytes: &[u8]) -> Result<KsirModule, KsirDecodeError> {
    let mut reader = Reader::new(bytes)?;
    let header = read_header(&mut reader)?;
    let effects = reader.u64()?;
    let budget = read_budget(&mut reader)?;

    let count = reader.count()?;
    let mut capabilities = Vec::with_capacity(count);
    for _ in 0..count {
        capabilities.push(read_capability(&mut reader)?);
    }
    let count = reader.count()?;
    let mut materials = Vec::with_capacity(count);
    for _ in 0..count {
        materials.push(read_material(&mut reader)?);
    }
    let count = reader.count()?;
    let mut symbols = Vec::with_capacity(count);
    for _ in 0..count {
        symbols.push(read_symbol(&mut reader)?);
    }
    let count = reader.count()?;
    let mut meanings = Vec::with_capacity(count);
    for _ in 0..count {
        meanings.push(read_meaning(&mut reader)?);
    }
    let count = reader.count()?;
    let mut relations = Vec::with_capacity(count);
    for _ in 0..count {
        relations.push(read_relation(&mut reader)?);
    }
    let count = reader.count()?;
    let mut constraints = Vec::with_capacity(count);
    for _ in 0..count {
        constraints.push(read_constraint(&mut reader)?);
    }
    let count = reader.count()?;
    let mut functions = Vec::with_capacity(count);
    for _ in 0..count {
        functions.push(read_function(&mut reader)?);
    }
    if reader.pos != reader.bytes.len() {
        return Err(reader.fail("trailing bytes after KSIR module"));
    }
    Ok(KsirModule {
        header,
        effects,
        capabilities,
        budget,
        materials,
        symbols,
        meanings,
        relations,
        constraints,
        functions,
    })
}
