//! Fail-closed decoding of canonical KSIR bytes (§15 Phase 3).
//!
//! The decoder mirrors [`crate::canonical_bytes`] exactly. Untrusted bytes are
//! bounded in size, item count and recursion depth before any allocation, and
//! every tag, discriminant and trailing byte is checked.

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
    HarmonyRelationKind, KsirBinaryOp, KsirExpr, KsirFunction, KsirHeader, KsirModule, KsirParam,
    KsirStmt, MappingDefinition, RelationId,
};

use crate::canonical::KSIR_HASH_DOMAIN;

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
            0 => Ok(false),
            1 => Ok(true),
            other => Err(self.fail(format!("invalid boolean discriminant {other}"))),
        }
    }

    fn span(&mut self) -> Result<Span, KsirDecodeError> {
        Ok(Span {
            source_id: SourceId(self.u32()?),
            start: self.u32()?,
            end: self.u32()?,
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
        "unit" => PrimitiveType::Unit,
        "bool" => PrimitiveType::Bool,
        "i8" => PrimitiveType::I8,
        "i16" => PrimitiveType::I16,
        "i32" => PrimitiveType::I32,
        "i64" => PrimitiveType::I64,
        "u8" => PrimitiveType::U8,
        "u16" => PrimitiveType::U16,
        "u32" => PrimitiveType::U32,
        "u64" => PrimitiveType::U64,
        "f32" => PrimitiveType::F32,
        "f64" => PrimitiveType::F64,
        "string" => PrimitiveType::String,
        "bytes" => PrimitiveType::Bytes,
        other => return Err(reader.fail(format!("unknown primitive type `{other}`"))),
    })
}

fn read_type(reader: &mut Reader<'_>, depth: usize) -> Result<Type, KsirDecodeError> {
    Reader::depth(depth)?;
    reader.tag("type")?;
    let next = depth + 1;
    Ok(match reader.u32()? {
        0 => Type::Primitive(read_primitive(reader)?),
        1 => {
            let count = reader.count()?;
            let mut fields = Vec::with_capacity(count);
            for _ in 0..count {
                fields.push(read_type(reader, next)?);
            }
            Type::Tuple(fields)
        }
        2 => {
            let inner = read_type(reader, next)?;
            let len = usize::try_from(reader.u64()?)
                .map_err(|_| reader.fail("array length exceeds usize"))?;
            Type::Array(Box::new(inner), len)
        }
        3 => Type::Vector(Box::new(read_type(reader, next)?)),
        4 => {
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
        5 => {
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
        6 => Type::Option(Box::new(read_type(reader, next)?)),
        7 => {
            let ok = read_type(reader, next)?;
            let err = read_type(reader, next)?;
            Type::Result(Box::new(ok), Box::new(err))
        }
        8 => {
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
        9 => Type::Reference(Box::new(read_type(reader, next)?)),
        10 => {
            let operation = reader.str()?;
            let resource = reader.str()?;
            Type::Capability(CapabilityType {
                operation,
                resource,
            })
        }
        11 => {
            let domain = match reader.u32()? {
                0 => SemanticDomain::Material,
                1 => SemanticDomain::Symbol,
                2 => SemanticDomain::Meaning,
                other => return Err(reader.fail(format!("unknown semantic domain {other}"))),
            };
            let type_id = SemanticTypeId(reader.str()?);
            Type::Semantic(SemanticType { domain, type_id })
        }
        12 => Type::Hash256,
        other => return Err(reader.fail(format!("unknown type discriminant {other}"))),
    })
}

fn read_header(reader: &mut Reader<'_>) -> Result<KsirHeader, KsirDecodeError> {
    reader.tag("header")?;
    let ksir_version = reader.str()?;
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
    reader.tag("budget")?;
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
    reader.tag("capability")?;
    Ok(CapabilitySpec {
        id: reader.str()?,
        operation: reader.str()?,
        resource: reader.str()?,
        quota: reader.u64()?,
    })
}

fn read_material(reader: &mut Reader<'_>) -> Result<MaterialNode, KsirDecodeError> {
    reader.tag("material")?;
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
            0 => Mutability::Immutable,
            1 => Mutability::Mutable,
            other => return Err(reader.fail(format!("unknown mutability {other}"))),
        };
        properties.push(MaterialProperty {
            property_id,
            value_type,
            mutability,
        });
    }
    let state = match reader.u32()? {
        0 => MaterialState::Undeclared,
        1 => MaterialState::Declared(reader.str()?),
        other => return Err(reader.fail(format!("unknown material state {other}"))),
    };
    let provenance = match reader.u32()? {
        0 => None,
        1 => Some(Provenance {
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
    reader.tag("symbol")?;
    let id = NodeId(reader.str()?);
    let type_id = SemanticTypeId(reader.str()?);
    let span = reader.span()?;
    let kind_name = reader.str()?;
    let representation = if kind_name == "Custom" {
        RepresentationKind::Custom(reader.str()?)
    } else {
        RepresentationKind::parse_name(&kind_name)
            .ok_or_else(|| reader.fail(format!("invalid representation `{kind_name}`")))?
    };
    let source = match reader.u32()? {
        0 => None,
        1 => Some(NodeId(reader.str()?)),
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
    reader.tag("meaning")?;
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
    let authority = MeaningAuthority::parse_name(&authority_name)
        .ok_or_else(|| reader.fail(format!("unknown authority `{authority_name}`")))?;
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
    reader.tag("relation")?;
    let id = RelationId(reader.str()?);
    let source = NodeId(reader.str()?);
    let target = NodeId(reader.str()?);
    let kind_name = reader.str()?;
    let kind = match kind_name.as_str() {
        "material_symbol" => HarmonyRelationKind::MaterialSymbol,
        "symbol_meaning" => HarmonyRelationKind::SymbolMeaning,
        "material_meaning" => HarmonyRelationKind::MaterialMeaning,
        "cross_source" => HarmonyRelationKind::CrossSource,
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
    reader.tag("constraint")?;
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
    reader.tag("expr")?;
    let next = depth + 1;
    Ok(match reader.u32()? {
        0 => KsirExpr::Int(reader.u64()?, read_type(reader, 0)?, reader.span()?),
        1 => KsirExpr::Bool(reader.bool_u32()?, read_type(reader, 0)?, reader.span()?),
        2 => KsirExpr::Str(reader.str()?, read_type(reader, 0)?, reader.span()?),
        3 => KsirExpr::Bytes(reader.bytes()?, read_type(reader, 0)?, reader.span()?),
        4 => KsirExpr::Var(reader.str()?, read_type(reader, 0)?, reader.span()?),
        5 => {
            let op = match reader.u32()? {
                0 => KsirBinaryOp::Add,
                1 => KsirBinaryOp::Sub,
                2 => KsirBinaryOp::Mul,
                3 => KsirBinaryOp::Div,
                4 => KsirBinaryOp::Eq,
                5 => KsirBinaryOp::Lt,
                other => return Err(reader.fail(format!("unknown binary op {other}"))),
            };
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
        6 => KsirExpr::Hash(
            Box::new(read_expr(reader, next)?),
            read_type(reader, 0)?,
            reader.span()?,
        ),
        7 => {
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
        8 => {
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
        other => return Err(reader.fail(format!("unknown expression discriminant {other}"))),
    })
}

fn read_stmt(reader: &mut Reader<'_>, depth: usize) -> Result<KsirStmt, KsirDecodeError> {
    Reader::depth(depth)?;
    reader.tag("stmt")?;
    let next = depth + 1;
    Ok(match reader.u32()? {
        0 => KsirStmt::Let {
            name: reader.str()?,
            ty: read_type(reader, 0)?,
            value: read_expr(reader, next)?,
            span: reader.span()?,
        },
        1 => {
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
        2 => {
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
    reader.tag("function")?;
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
/// Fails closed on malformed domain prefix, tags, discriminants, UTF-8,
/// out-of-range lengths, trailing bytes or excessive nesting.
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
