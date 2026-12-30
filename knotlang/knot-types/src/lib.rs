#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! KnotLang type system, including traditional data types and typed
//! three-source semantic types (ARCH-003 §5).
//!
//! Semantic domains are distinct types, never three plain string labels.

use knot_diagnostics::{Diagnostic, DiagnosticCode};

/// Primitive data types supported by the language (§5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrimitiveType {
    /// No value.
    Unit,
    /// Boolean.
    Bool,
    /// Signed 8-bit integer.
    I8,
    /// Signed 16-bit integer.
    I16,
    /// Signed 32-bit integer.
    I32,
    /// Signed 64-bit integer.
    I64,
    /// Unsigned 8-bit integer.
    U8,
    /// Unsigned 16-bit integer.
    U16,
    /// Unsigned 32-bit integer.
    U32,
    /// Unsigned 64-bit integer.
    U64,
    /// 32-bit floating point.
    F32,
    /// 64-bit floating point.
    F64,
    /// UTF-8 string.
    String,
    /// Opaque byte string.
    Bytes,
}

impl PrimitiveType {
    /// canonical spelling of the primitive.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Bool => "bool",
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::String => "string",
            Self::Bytes => "bytes",
        }
    }
}

/// One of the three independent semantic domains (§5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SemanticDomain {
    /// Objective objects, resources and observable state.
    Material,
    /// Representations, symbols and models.
    Symbol,
    /// Intent, goals, constraints and authorization.
    Meaning,
}

impl SemanticDomain {
    /// Stable spelling of the domain.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Material => "material",
            Self::Symbol => "symbol",
            Self::Meaning => "meaning",
        }
    }
}

/// Stable identity of a semantic node across the three domains.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub String);

impl NodeId {
    /// Construct a node id from its declared name.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
}

/// Stable identity of a semantic type.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemanticTypeId(pub String);

impl SemanticTypeId {
    /// Construct a semantic type id from its declared name.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
}

/// A typed semantic identity; distinct from storage types.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SemanticType {
    /// Domain of the semantic node.
    pub domain: SemanticDomain,
    /// Stable type identity within that domain.
    pub type_id: SemanticTypeId,
}

/// Named struct type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StructType {
    /// Struct name.
    pub name: String,
    /// Typed fields in declaration order.
    pub fields: Vec<(String, Type)>,
}

/// Named enum type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EnumType {
    /// Enum name.
    pub name: String,
    /// Variants with optional payload types.
    pub variants: Vec<(String, Vec<Type>)>,
}

/// Function type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FunctionType {
    /// Parameter types in order.
    pub params: Vec<Type>,
    /// Return type.
    pub returns: Box<Type>,
}

/// Capability type describing an authorized operation on a resource.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CapabilityType {
    /// Operation name, e.g. `FILE_READ`.
    pub operation: String,
    /// Resource identifier.
    pub resource: String,
}

/// Complete KnotLang type (§5.3).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Type {
    /// Primitive data type.
    Primitive(PrimitiveType),
    /// Fixed-length heterogeneous tuple.
    Tuple(Vec<Type>),
    /// Fixed-length homogeneous array.
    Array(Box<Type>, usize),
    /// Dynamic-length homogeneous vector.
    Vector(Box<Type>),
    /// Named struct.
    Struct(StructType),
    /// Named enum.
    Enum(EnumType),
    /// Optional value.
    Option(Box<Type>),
    /// Success or error result.
    Result(Box<Type>, Box<Type>),
    /// Function signature type.
    Function(FunctionType),
    /// Borrowed reference.
    Reference(Box<Type>),
    /// Explicit capability type.
    Capability(CapabilityType),
    /// Typed three-source semantic value.
    Semantic(SemanticType),
    /// 256-bit digest value (executable in LBM 0.1).
    Hash256,
}

impl Type {
    /// Construct a primitive type.
    pub const fn primitive(value: PrimitiveType) -> Self {
        Self::Primitive(value)
    }

    /// Unit type.
    pub const fn unit() -> Self {
        Self::Primitive(PrimitiveType::Unit)
    }

    /// Boolean type.
    pub const fn bool() -> Self {
        Self::Primitive(PrimitiveType::Bool)
    }

    /// Unsigned 64-bit integer type.
    pub const fn u64() -> Self {
        Self::Primitive(PrimitiveType::U64)
    }

    /// Semantic type of a named node.
    pub fn semantic(domain: SemanticDomain, type_id: impl Into<String>) -> Self {
        Self::Semantic(SemanticType {
            domain,
            type_id: SemanticTypeId(type_id.into()),
        })
    }

    /// Parse a named type. Only canonical primitive names and `hash256` are
    /// accepted; composite and semantic types are constructed explicitly.
    pub fn parse_name(name: &str) -> Option<Self> {
        let primitive = match name {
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
            _ => {
                return (name == "hash256").then_some(Self::Hash256);
            }
        };
        Some(Self::Primitive(primitive))
    }

    /// True when this type has a safe, exact mapping to LBM 0.1 BSIR (§8.3).
    pub fn is_lbm_executable(&self) -> bool {
        matches!(
            self,
            Self::Primitive(
                PrimitiveType::Unit
                    | PrimitiveType::Bool
                    | PrimitiveType::U64
                    | PrimitiveType::Bytes
            ) | Self::Hash256
        )
    }

    /// Stable display name.
    pub fn display(&self) -> String {
        match self {
            Self::Primitive(primitive) => primitive.as_str().into(),
            Self::Tuple(fields) => format!(
                "({})",
                fields
                    .iter()
                    .map(Self::display)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::Array(inner, len) => format!("[{}; {len}]", inner.display()),
            Self::Vector(inner) => format!("vec<{}>", inner.display()),
            Self::Struct(struct_ty) => struct_ty.name.clone(),
            Self::Enum(enum_ty) => enum_ty.name.clone(),
            Self::Option(inner) => format!("option<{}>", inner.display()),
            Self::Result(ok, err) => format!("result<{}, {}>", ok.display(), err.display()),
            Self::Function(func) => format!(
                "fn({}) -> {}",
                func.params
                    .iter()
                    .map(Self::display)
                    .collect::<Vec<_>>()
                    .join(", "),
                func.returns.display()
            ),
            Self::Reference(inner) => format!("&{}", inner.display()),
            Self::Capability(cap) => format!("cap<{}:{}>", cap.operation, cap.resource),
            Self::Semantic(semantic) => {
                format!(
                    "semantic::{}::{}",
                    semantic.domain.as_str(),
                    semantic.type_id.0
                )
            }
            Self::Hash256 => "hash256".into(),
        }
    }
}

/// Binary operator in the type checker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BinaryOp {
    /// Addition.
    Add,
    /// Subtraction.
    Sub,
    /// Multiplication.
    Mul,
    /// Division.
    Div,
    /// Equality.
    Eq,
    /// Less-than.
    Lt,
}

/// Strict type compatibility: no implicit conversions are allowed (§5.5).
pub fn types_compatible(expected: &Type, actual: &Type) -> bool {
    expected == actual
}

/// Check a binary operator's operand and result types.
pub fn check_binary(op: BinaryOp, lhs: &Type, rhs: &Type) -> Result<Type, String> {
    if !types_compatible(lhs, rhs) {
        return Err(format!(
            "operator requires matching operand types, got {} and {}",
            lhs.display(),
            rhs.display()
        ));
    }
    match op {
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div => {
            if *lhs == Type::u64() {
                Ok(Type::u64())
            } else {
                Err(format!(
                    "arithmetic operator requires u64 operands, got {}",
                    lhs.display()
                ))
            }
        }
        BinaryOp::Eq => match lhs {
            Type::Primitive(
                PrimitiveType::Bool
                | PrimitiveType::U64
                | PrimitiveType::String
                | PrimitiveType::Bytes,
            ) => Ok(Type::bool()),
            _ => Err(format!("`==` is not defined for {}", lhs.display())),
        },
        BinaryOp::Lt => {
            if *lhs == Type::u64() {
                Ok(Type::bool())
            } else {
                Err(format!("`<` requires u64 operands, got {}", lhs.display()))
            }
        }
    }
}

/// Check struct field names and types against their declared definitions.
pub fn check_struct_fields(
    struct_ty: &StructType,
    values: &[(String, Type)],
) -> Result<(), String> {
    if struct_ty.fields.len() != values.len() {
        return Err(format!(
            "struct `{}` expects {} fields, got {}",
            struct_ty.name,
            struct_ty.fields.len(),
            values.len()
        ));
    }
    for ((expected_name, expected_ty), (actual_name, actual_ty)) in
        struct_ty.fields.iter().zip(values.iter())
    {
        if expected_name != actual_name || !types_compatible(expected_ty, actual_ty) {
            return Err(format!(
                "struct `{}` field `{expected_name}: {}` mismatch",
                struct_ty.name,
                expected_ty.display()
            ));
        }
    }
    Ok(())
}

/// Check enum variant payload types against a variant declaration.
pub fn check_enum_variant(
    enum_ty: &EnumType,
    variant: &str,
    payloads: &[Type],
) -> Result<(), String> {
    let Some((_, expected)) = enum_ty.variants.iter().find(|(name, _)| name == variant) else {
        return Err(format!(
            "unknown variant `{variant}` of enum `{}`",
            enum_ty.name
        ));
    };
    if expected.len() != payloads.len()
        || !expected
            .iter()
            .zip(payloads.iter())
            .all(|(a, b)| types_compatible(a, b))
    {
        return Err(format!(
            "payload mismatch for variant `{}` of enum `{}`",
            variant, enum_ty.name
        ));
    }
    Ok(())
}

/// Effect bit positions matching LBM 0.1 `EffectSet`.
pub fn parse_effect(name: &str) -> Option<u64> {
    Some(match name {
        "PURE" => 0,
        "FS_READ" => 1 << 0,
        "FS_WRITE" => 1 << 1,
        "NET_CONNECT" => 1 << 2,
        "NET_SEND" => 1 << 3,
        "CLOCK_READ" => 1 << 4,
        "RANDOM_READ" => 1 << 5,
        "PROCESS_SPAWN" => 1 << 6,
        "CRYPTO_SIGN" => 1 << 7,
        "STATE_MUTATE" => 1 << 8,
        _ => return None,
    })
}

/// Effect compatibility: `declared` must cover every bit of `required`.
pub fn effect_compatible(declared: u64, required: u64) -> bool {
    (declared & required) == required
}

/// Type-check failure as a stable K301 diagnostic.
pub fn type_error(message: impl Into<String>, span: Option<knot_diagnostics::Span>) -> Diagnostic {
    Diagnostic::error(DiagnosticCode::K301, message, span)
}
