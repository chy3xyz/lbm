#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! KnotLang type system, including traditional data types and typed
//! three-source semantic types (ARCH-003 §5).
//!
//! Semantic domains are distinct types, never three plain string labels.

use std::collections::{HashMap, HashSet};

/// Maximum recursive type nesting depth for Stage A executable types (ADR-034 D3).
pub const STAGE_A_MAX_DEPTH: usize = 32;
/// Maximum declared length of a Stage A fixed-size array (ADR-034 D3).
pub const STAGE_A_MAX_ARRAY_LEN: usize = 4096;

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

/// Kind of a typed three-source relation (§6.7, §7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SemanticRelationKind {
    /// Material-to-symbol mapping (H4).
    MaterialSymbol,
    /// Symbol-to-meaning assignment (H5).
    SymbolMeaning,
    /// Material-to-meaning intent (H6).
    MaterialMeaning,
    /// Relation across multiple distinct semantic domains (H7).
    CrossSource,
}

impl SemanticRelationKind {
    /// Stable spelling of the relation kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaterialSymbol => "material_symbol",
            Self::SymbolMeaning => "symbol_meaning",
            Self::MaterialMeaning => "material_meaning",
            Self::CrossSource => "cross_source",
        }
    }

    /// Expected `(source, target)` domains for directed relations.
    pub const fn expected_domains(self) -> Option<(SemanticDomain, SemanticDomain)> {
        match self {
            Self::MaterialSymbol => Some((SemanticDomain::Material, SemanticDomain::Symbol)),
            Self::SymbolMeaning => Some((SemanticDomain::Symbol, SemanticDomain::Meaning)),
            Self::MaterialMeaning => Some((SemanticDomain::Material, SemanticDomain::Meaning)),
            Self::CrossSource => None,
        }
    }
}

/// Registry of typed semantic identities and relation rules (§5.4, §5.5).
///
/// A [`SemanticTypeId`] is scoped by its [`SemanticDomain`]: the same identifier
/// can denote distinct semantic types in different domains.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SemanticTypeRegistry {
    /// Semantic type assigned to each declared node.
    node_types: HashMap<NodeId, SemanticType>,
    /// Declared semantic types.
    types: HashSet<SemanticType>,
    /// Explicitly allowed `(left, right, relation)` type pairs.
    relations: HashSet<(SemanticType, SemanticType, SemanticRelationKind)>,
    /// Typed derivation links `derived -> base`.
    derivations: HashMap<SemanticType, SemanticType>,
}

impl SemanticTypeRegistry {
    /// Construct an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a semantic type definition.
    pub fn register_type(&mut self, ty: SemanticType) -> Result<(), String> {
        if ty.type_id.0.trim().is_empty() {
            return Err("semantic type id must not be empty".into());
        }
        self.types.insert(ty);
        Ok(())
    }

    /// Register the semantic type of a declared node.
    pub fn register_node(&mut self, node: NodeId, ty: SemanticType) -> Result<(), String> {
        if node.0.trim().is_empty() {
            return Err("semantic node id must not be empty".into());
        }
        self.register_type(ty.clone())?;
        if let Some(previous) = self.node_types.get(&node) {
            if previous != &ty {
                return Err(format!(
                    "node `{}` already has type `semantic::{}::{}`",
                    node.0,
                    previous.domain.as_str(),
                    previous.type_id.0
                ));
            }
        }
        self.node_types.insert(node, ty);
        Ok(())
    }

    /// Declare that `left` and `right` are type-compatible under `relation`.
    pub fn register_relation(
        &mut self,
        left: SemanticType,
        right: SemanticType,
        relation: SemanticRelationKind,
    ) -> Result<(), String> {
        self.check_relation_domains(&left, &right, relation)?;
        if !self.types.contains(&left) || !self.types.contains(&right) {
            return Err("relation refers to an unregistered semantic type".into());
        }
        self.relations.insert((left, right, relation));
        Ok(())
    }

    /// Declare that `derived` is a typed derivation of `base` in another domain.
    pub fn register_derivation(
        &mut self,
        derived: SemanticType,
        base: SemanticType,
    ) -> Result<(), String> {
        if derived.domain == base.domain {
            return Err("derived semantic type must belong to a different domain".into());
        }
        if !self.types.contains(&derived) || !self.types.contains(&base) {
            return Err("derivation refers to an unregistered semantic type".into());
        }
        self.derivations.insert(derived, base);
        Ok(())
    }

    /// Look up the semantic type registered for `node`.
    pub fn node_type(&self, node: &NodeId) -> Option<&SemanticType> {
        self.node_types.get(node)
    }

    /// Alias of [`Self::node_type`].
    pub fn get_node(&self, node: &NodeId) -> Option<&SemanticType> {
        self.node_type(node)
    }

    /// Look up a semantic type by domain and identifier.
    pub fn type_by_domain(
        &self,
        domain: SemanticDomain,
        id: &SemanticTypeId,
    ) -> Option<&SemanticType> {
        let candidate = SemanticType {
            domain,
            type_id: id.clone(),
        };
        self.types.get(&candidate)
    }

    /// Look up a semantic type by identifier when unambiguous across domains.
    pub fn get_type(&self, id: &SemanticTypeId) -> Option<&SemanticType> {
        let mut found: Option<&SemanticType> = None;
        for domain in [
            SemanticDomain::Material,
            SemanticDomain::Symbol,
            SemanticDomain::Meaning,
        ] {
            if let Some(ty) = self.type_by_domain(domain, id) {
                if found.is_some() {
                    return None;
                }
                found = Some(ty);
            }
        }
        found
    }

    /// Alias of [`Self::get_type`].
    pub fn resolve_type(&self, id: &SemanticTypeId) -> Option<&SemanticType> {
        self.get_type(id)
    }

    /// True when `ty` is registered in this registry.
    pub fn contains_type(&self, ty: &SemanticType) -> bool {
        self.types.contains(ty)
    }

    /// Check domain combination and type compatibility under `relation` (§5.5, §7.3).
    ///
    /// Both type identifiers must be registered in the domains required by the
    /// relation. Compatibility holds when the identifiers match across domains,
    /// an explicit relation link was registered, or a derivation chain connects
    /// the target type to the source type. No implicit conversion is applied.
    pub fn semantic_relation_compatible(
        &self,
        left: &SemanticTypeId,
        right: &SemanticTypeId,
        relation: SemanticRelationKind,
    ) -> bool {
        let Some((left_domain, right_domain)) = self.relation_domains(left, right, relation) else {
            return false;
        };
        let left_ty = SemanticType {
            domain: left_domain,
            type_id: left.clone(),
        };
        let right_ty = SemanticType {
            domain: right_domain,
            type_id: right.clone(),
        };
        if !self.types.contains(&left_ty) || !self.types.contains(&right_ty) {
            return false;
        }
        // A cross-source relation never discharges on matching type ids alone;
        // it needs an explicit relation or a declared derivation chain.
        (relation != SemanticRelationKind::CrossSource && left_ty.type_id == right_ty.type_id)
            || self
                .relations
                .contains(&(left_ty.clone(), right_ty.clone(), relation))
            || self.derives_from(&right_ty, &left_ty)
            || (relation == SemanticRelationKind::CrossSource
                && self.derives_from(&left_ty, &right_ty))
    }

    fn relation_domains(
        &self,
        left: &SemanticTypeId,
        right: &SemanticTypeId,
        relation: SemanticRelationKind,
    ) -> Option<(SemanticDomain, SemanticDomain)> {
        if let Some(pair) = relation.expected_domains() {
            return Some(pair);
        }
        let domains_of = |id: &SemanticTypeId| -> Vec<SemanticDomain> {
            [
                SemanticDomain::Material,
                SemanticDomain::Symbol,
                SemanticDomain::Meaning,
            ]
            .into_iter()
            .filter(|domain| self.type_by_domain(*domain, id).is_some())
            .collect()
        };
        let left_domains = domains_of(left);
        let right_domains = domains_of(right);
        for left_domain in left_domains {
            for right_domain in &right_domains {
                if left_domain != *right_domain {
                    return Some((left_domain, *right_domain));
                }
            }
        }
        None
    }

    fn check_relation_domains(
        &self,
        left: &SemanticType,
        right: &SemanticType,
        relation: SemanticRelationKind,
    ) -> Result<(), String> {
        match relation.expected_domains() {
            Some((expected_left, expected_right))
                if left.domain == expected_left && right.domain == expected_right =>
            {
                Ok(())
            }
            Some((expected_left, expected_right)) => Err(format!(
                "`{}` expects ({}, {}), got ({}, {})",
                relation.as_str(),
                expected_left.as_str(),
                expected_right.as_str(),
                left.domain.as_str(),
                right.domain.as_str()
            )),
            None if left.domain != right.domain => Ok(()),
            None => Err("cross_source requires endpoints from distinct domains".into()),
        }
    }

    fn derives_from(&self, derived: &SemanticType, base: &SemanticType) -> bool {
        let mut current = derived;
        let mut visited = HashSet::new();
        while let Some(parent) = self.derivations.get(current) {
            if parent == base {
                return true;
            }
            if !visited.insert(parent) {
                return false;
            }
            current = parent;
        }
        false
    }
}

/// Built-in semantic type registry with core domain types and relation rules.
pub fn builtin_registry() -> SemanticTypeRegistry {
    let mut registry = SemanticTypeRegistry::new();
    let resource = SemanticType {
        domain: SemanticDomain::Material,
        type_id: SemanticTypeId::new("Resource"),
    };
    let state = SemanticType {
        domain: SemanticDomain::Material,
        type_id: SemanticTypeId::new("State"),
    };
    let representation = SemanticType {
        domain: SemanticDomain::Symbol,
        type_id: SemanticTypeId::new("Representation"),
    };
    let hash = SemanticType {
        domain: SemanticDomain::Symbol,
        type_id: SemanticTypeId::new("Hash"),
    };
    let intent = SemanticType {
        domain: SemanticDomain::Meaning,
        type_id: SemanticTypeId::new("Intent"),
    };
    let constraint = SemanticType {
        domain: SemanticDomain::Meaning,
        type_id: SemanticTypeId::new("Constraint"),
    };
    for ty in [
        resource.clone(),
        state.clone(),
        representation.clone(),
        hash.clone(),
        intent.clone(),
        constraint.clone(),
    ] {
        registry
            .register_type(ty)
            .expect("builtin type id is valid");
    }
    registry
        .register_node(NodeId::new("material::resource"), resource.clone())
        .expect("builtin node id is valid");
    registry
        .register_node(NodeId::new("material::state"), state)
        .expect("builtin node id is valid");
    registry
        .register_node(
            NodeId::new("symbol::representation"),
            representation.clone(),
        )
        .expect("builtin node id is valid");
    registry
        .register_node(NodeId::new("symbol::hash"), hash.clone())
        .expect("builtin node id is valid");
    registry
        .register_node(NodeId::new("meaning::intent"), intent.clone())
        .expect("builtin node id is valid");
    registry
        .register_node(NodeId::new("meaning::constraint"), constraint.clone())
        .expect("builtin node id is valid");
    registry
        .register_relation(
            resource.clone(),
            representation.clone(),
            SemanticRelationKind::MaterialSymbol,
        )
        .expect("builtin material_symbol rule is valid");
    registry
        .register_derivation(hash, resource.clone())
        .expect("builtin hash derivation is valid");
    registry
        .register_relation(representation, intent, SemanticRelationKind::SymbolMeaning)
        .expect("builtin symbol_meaning rule is valid");
    registry
        .register_relation(resource, constraint, SemanticRelationKind::MaterialMeaning)
        .expect("builtin material_meaning rule is valid");
    registry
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

/// Borrowed enum name together with its canonical variant/payload shape.
pub type EnumVariants<'a> = (&'a str, Vec<(String, Vec<Type>)>);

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

    /// Parse a qualified primitive or `Hash256` spelling (§5.2).
    ///
    /// Accepts canonical lowercase spellings (`u64`, `hash256`), PascalCase
    /// spellings (`U64`, `Hash256`) and common type path prefixes such as
    /// `PrimitiveType::U64` or `knot_types::Type::Bool`.
    pub fn parse_qualified(name: &str) -> Option<Self> {
        let mut rest = name.trim();
        loop {
            let prefix = [
                "knot_types::",
                "types::",
                "Type::",
                "PrimitiveType::",
                "primitive::",
            ]
            .into_iter()
            .find(|prefix| rest.starts_with(*prefix));
            match prefix {
                Some(prefix) => rest = rest[prefix.len()..].trim_start(),
                None => break,
            }
        }
        Self::parse_name(&rest.to_ascii_lowercase())
    }

    /// Parse a simple composite type expression (§5.3).
    ///
    /// Supports primitives and `Hash256`, tuples `(u64, bool)`, arrays
    /// `[u64; 4]`, vectors `vec<u64>` / `[u64]`, `Option<T>`, `Result<T, E>`,
    /// references `&T`, capabilities `cap<OP:resource>` and semantic type names
    /// `semantic::material::Resource`.
    pub fn parse_expr(text: &str) -> Option<Self> {
        let mut parser = TypeExprParser::new(text);
        let ty = parser.parse_type()?;
        parser.skip_ws();
        (parser.pos == parser.chars.len()).then_some(ty)
    }

    /// True when this type has a safe, exact mapping to LBM 0.1 BSIR (§8.3).
    ///
    /// Frozen 0.1 semantics: only scalar values are executable. This method is
    /// deliberately unchanged by the Stage A extension.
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

    /// True when this type has a safe, exact mapping to LBM 0.2 Semantic
    /// Contract Stage A (ADR-034 D2/D3).
    ///
    /// Allows `unit`, `bool`, `u64`, `bytes`, `hash256` and recursive
    /// `Struct` / `Enum` / `Tuple` / `Array` / `Option` / `Result` shapes up to
    /// [`STAGE_A_MAX_DEPTH`] and [`STAGE_A_MAX_ARRAY_LEN`] without cycles.
    /// Stage B primitives (`i8`..`i64`, `u8`..`u32`, `f32`, `f64`, executable
    /// `string`) and `Vector` / `Reference` / `Function` / `Capability` /
    /// `Semantic` are rejected.
    pub fn is_stage_a_executable(&self) -> bool {
        self.stage_a_executable_at(1, &mut HashSet::new())
    }

    fn stage_a_executable_at(&self, depth: usize, seen: &mut HashSet<*const Type>) -> bool {
        if depth > STAGE_A_MAX_DEPTH || !seen.insert(std::ptr::from_ref(self)) {
            return false;
        }
        let next = depth + 1;
        let ok = match self {
            Self::Primitive(
                PrimitiveType::Unit
                | PrimitiveType::Bool
                | PrimitiveType::U64
                | PrimitiveType::Bytes,
            )
            | Self::Hash256 => true,
            Self::Tuple(items) => items
                .iter()
                .all(|item| item.stage_a_executable_at(next, seen)),
            Self::Array(inner, len) => {
                *len <= STAGE_A_MAX_ARRAY_LEN && inner.stage_a_executable_at(next, seen)
            }
            Self::Struct(struct_ty) => struct_ty
                .fields
                .iter()
                .all(|(_, ty)| ty.stage_a_executable_at(next, seen)),
            Self::Enum(enum_ty) => enum_ty.variants.iter().all(|(_, payload)| {
                payload
                    .iter()
                    .all(|ty| ty.stage_a_executable_at(next, seen))
            }),
            Self::Option(inner) => inner.stage_a_executable_at(next, seen),
            Self::Result(ok, err) => {
                ok.stage_a_executable_at(next, seen) && err.stage_a_executable_at(next, seen)
            }
            Self::Vector(_)
            | Self::Reference(_)
            | Self::Function(_)
            | Self::Capability(_)
            | Self::Semantic(_)
            | Self::Primitive(_) => false,
        };
        seen.remove(&std::ptr::from_ref(self));
        ok
    }

    /// Named enum view of `Type::Enum` and the canonical `Option` / `Result`
    /// enum sugar, in canonical variant order.
    ///
    /// `Option<T>` is `Enum("Option", [None, Some(T)])`; `Result<T, E>` is
    /// `Enum("Result", [Ok(T), Err(E)])`.
    pub fn enum_variants(&self) -> Option<EnumVariants<'_>> {
        match self {
            Self::Enum(enum_ty) => Some((enum_ty.name.as_str(), enum_ty.variants.clone())),
            Self::Option(inner) => Some((
                "Option",
                vec![
                    ("None".into(), Vec::new()),
                    ("Some".into(), vec![(**inner).clone()]),
                ],
            )),
            Self::Result(ok, err) => Some((
                "Result",
                vec![
                    ("Ok".into(), vec![(**ok).clone()]),
                    ("Err".into(), vec![(**err).clone()]),
                ],
            )),
            _ => None,
        }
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
    /// Remainder.
    Rem,
    /// Equality.
    Eq,
    /// Inequality.
    Ne,
    /// Less-than.
    Lt,
    /// Less-than-or-equal.
    Le,
    /// Greater-than-or-equal.
    Ge,
    /// Boolean conjunction.
    And,
    /// Boolean disjunction.
    Or,
}

/// Unary operator in the type checker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnaryOp {
    /// Boolean negation (`!`).
    Not,
}

/// Strict type compatibility: no implicit conversions are allowed (§5.5).
///
/// Structured types compare by name and recursive structure (`Struct` / `Enum`
/// by name plus ordered fields/variants, `Tuple` / `Array` by structure).
/// Canonical `Option<T>` / `Result<T, E>` sugar is compatible with the
/// corresponding `Type::Enum` enum shape (ADR-034 D2).
pub fn types_compatible(expected: &Type, actual: &Type) -> bool {
    compatible_at(expected, actual, 0)
}

fn compatible_at(expected: &Type, actual: &Type, depth: usize) -> bool {
    if depth > STAGE_A_MAX_DEPTH {
        return false;
    }
    let next = depth + 1;
    match (expected, actual) {
        (Type::Primitive(left), Type::Primitive(right)) => left == right,
        (Type::Hash256, Type::Hash256) => true,
        (Type::Tuple(left), Type::Tuple(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right.iter())
                    .all(|(a, b)| compatible_at(a, b, next))
        }
        (Type::Array(left, left_len), Type::Array(right, right_len)) => {
            left_len == right_len && compatible_at(left, right, next)
        }
        (Type::Struct(left), Type::Struct(right)) => {
            left.name == right.name
                && left.fields.len() == right.fields.len()
                && left.fields.iter().zip(right.fields.iter()).all(
                    |((left_name, left_ty), (right_name, right_ty))| {
                        left_name == right_name && compatible_at(left_ty, right_ty, next)
                    },
                )
        }
        (Type::Enum(left), Type::Enum(right)) => {
            left.name == right.name
                && left.variants.len() == right.variants.len()
                && left.variants.iter().zip(right.variants.iter()).all(
                    |((left_name, left_payload), (right_name, right_payload))| {
                        left_name == right_name
                            && left_payload.len() == right_payload.len()
                            && left_payload
                                .iter()
                                .zip(right_payload.iter())
                                .all(|(a, b)| compatible_at(a, b, next))
                    },
                )
        }
        (Type::Option(left), Type::Option(right)) => compatible_at(left, right, next),
        (Type::Result(left_ok, left_err), Type::Result(right_ok, right_err)) => {
            compatible_at(left_ok, right_ok, next) && compatible_at(left_err, right_err, next)
        }
        (Type::Option(inner), Type::Enum(enum_ty)) | (Type::Enum(enum_ty), Type::Option(inner)) => {
            enum_ty.name == "Option"
                && enum_ty.variants.len() == 2
                && enum_ty.variants[0].0 == "None"
                && enum_ty.variants[0].1.is_empty()
                && enum_ty.variants[1].0 == "Some"
                && enum_ty.variants[1].1.len() == 1
                && compatible_at(inner, &enum_ty.variants[1].1[0], next)
        }
        (Type::Result(ok, err), Type::Enum(enum_ty))
        | (Type::Enum(enum_ty), Type::Result(ok, err)) => {
            enum_ty.name == "Result"
                && enum_ty.variants.len() == 2
                && enum_ty.variants[0].0 == "Ok"
                && enum_ty.variants[0].1.len() == 1
                && enum_ty.variants[1].0 == "Err"
                && enum_ty.variants[1].1.len() == 1
                && compatible_at(ok, &enum_ty.variants[0].1[0], next)
                && compatible_at(err, &enum_ty.variants[1].1[0], next)
        }
        (Type::Vector(left), Type::Vector(right)) => compatible_at(left, right, next),
        (Type::Reference(left), Type::Reference(right)) => compatible_at(left, right, next),
        (Type::Function(left), Type::Function(right)) => {
            left.params.len() == right.params.len()
                && left
                    .params
                    .iter()
                    .zip(right.params.iter())
                    .all(|(a, b)| compatible_at(a, b, next))
                && compatible_at(&left.returns, &right.returns, next)
        }
        (Type::Capability(left), Type::Capability(right)) => {
            left.operation == right.operation && left.resource == right.resource
        }
        (Type::Semantic(left), Type::Semantic(right)) => {
            left.domain == right.domain && left.type_id == right.type_id
        }
        _ => false,
    }
}

/// Check a unary operator's operand and result types.
pub fn check_unary(op: UnaryOp, operand: &Type) -> Result<Type, String> {
    match op {
        UnaryOp::Not if *operand == Type::bool() => Ok(Type::bool()),
        UnaryOp::Not => Err(format!(
            "`!` requires bool operand, got {}",
            operand.display()
        )),
    }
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
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem => {
            if *lhs == Type::u64() {
                Ok(Type::u64())
            } else {
                Err(format!(
                    "arithmetic operator requires u64 operands, got {}",
                    lhs.display()
                ))
            }
        }
        BinaryOp::Eq | BinaryOp::Ne => match lhs {
            Type::Primitive(
                PrimitiveType::Bool
                | PrimitiveType::U64
                | PrimitiveType::String
                | PrimitiveType::Bytes,
            ) => Ok(Type::bool()),
            _ => Err(format!(
                "comparison operator is not defined for {}",
                lhs.display()
            )),
        },
        BinaryOp::Lt | BinaryOp::Le | BinaryOp::Ge => {
            if *lhs == Type::u64() {
                Ok(Type::bool())
            } else {
                Err(format!(
                    "ordering operator requires u64 operands, got {}",
                    lhs.display()
                ))
            }
        }
        BinaryOp::And | BinaryOp::Or => {
            if *lhs == Type::bool() {
                Ok(Type::bool())
            } else {
                Err(format!(
                    "logical operator requires bool operands, got {}",
                    lhs.display()
                ))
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

/// Recursive-descent parser for simple type expressions (`Type::parse_expr`).
struct TypeExprParser {
    chars: Vec<char>,
    pos: usize,
    depth: usize,
}

impl TypeExprParser {
    /// Maximum recursion depth for untrusted type expression spellings.
    const MAX_DEPTH: usize = 64;

    fn new(text: &str) -> Self {
        Self {
            chars: text.chars().collect(),
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, expected: char) -> bool {
        self.skip_ws();
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_ident(&mut self) -> Option<String> {
        self.skip_ws();
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || c == '_' {
                self.pos += 1;
            } else if c == ':' && self.chars.get(self.pos + 1) == Some(&':') {
                self.pos += 2;
            } else {
                break;
            }
        }
        (start < self.pos).then(|| self.chars[start..self.pos].iter().collect())
    }

    fn parse_domain(&mut self) -> Option<SemanticDomain> {
        match self.parse_ident()?.to_ascii_lowercase().as_str() {
            "material" => Some(SemanticDomain::Material),
            "symbol" => Some(SemanticDomain::Symbol),
            "meaning" => Some(SemanticDomain::Meaning),
            _ => None,
        }
    }

    fn parse_type(&mut self) -> Option<Type> {
        if self.depth >= Self::MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let parsed = self.parse_type_inner();
        self.depth -= 1;
        parsed
    }

    fn parse_type_inner(&mut self) -> Option<Type> {
        self.skip_ws();
        match self.peek()? {
            '&' => {
                self.pos += 1;
                Some(Type::Reference(Box::new(self.parse_type()?)))
            }
            '(' => {
                self.pos += 1;
                if self.eat(')') {
                    return Some(Type::unit());
                }
                let first = self.parse_type()?;
                let mut items = vec![first];
                let mut trailing_comma = false;
                while self.eat(',') {
                    trailing_comma = true;
                    self.skip_ws();
                    if self.peek() == Some(')') {
                        break;
                    }
                    items.push(self.parse_type()?);
                    trailing_comma = false;
                }
                if !self.eat(')') {
                    return None;
                }
                if items.len() == 1 && !trailing_comma {
                    Some(items.pop()?)
                } else {
                    Some(Type::Tuple(items))
                }
            }
            '[' => {
                self.pos += 1;
                let inner = self.parse_type()?;
                if self.eat(';') {
                    self.skip_ws();
                    let start = self.pos;
                    while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                        self.pos += 1;
                    }
                    if start == self.pos {
                        return None;
                    }
                    let digits: String = self.chars[start..self.pos].iter().collect();
                    let len = digits.parse().ok()?;
                    if !self.eat(']') {
                        return None;
                    }
                    Some(Type::Array(Box::new(inner), len))
                } else {
                    if !self.eat(']') {
                        return None;
                    }
                    Some(Type::Vector(Box::new(inner)))
                }
            }
            c if c.is_ascii_alphabetic() || c == '_' => self.parse_named(),
            _ => None,
        }
    }

    fn parse_named(&mut self) -> Option<Type> {
        let name = self.parse_ident()?;
        let segments: Vec<&str> = name.split("::").collect();
        if segments.len() >= 3 && segments[0].eq_ignore_ascii_case("semantic") {
            let domain = match segments[1].to_ascii_lowercase().as_str() {
                "material" => SemanticDomain::Material,
                "symbol" => SemanticDomain::Symbol,
                "meaning" => SemanticDomain::Meaning,
                _ => return None,
            };
            let id = segments[2..].join("::");
            return (!id.is_empty()).then(|| Type::semantic(domain, id));
        }
        if !self.eat('<') {
            return Type::parse_qualified(&name);
        }
        match name.to_ascii_lowercase().as_str() {
            "option" => {
                let inner = self.parse_type()?;
                self.eat('>').then_some(Type::Option(Box::new(inner)))
            }
            "result" => {
                let ok = self.parse_type()?;
                if !self.eat(',') {
                    return None;
                }
                let err = self.parse_type()?;
                self.eat('>')
                    .then_some(Type::Result(Box::new(ok), Box::new(err)))
            }
            "vec" | "vector" => {
                let inner = self.parse_type()?;
                self.eat('>').then_some(Type::Vector(Box::new(inner)))
            }
            "cap" | "capability" => {
                let operation = self.parse_ident()?;
                if !self.eat(':') {
                    return None;
                }
                let resource = self.parse_ident()?;
                self.eat('>').then_some(Type::Capability(CapabilityType {
                    operation,
                    resource,
                }))
            }
            "semantic" => {
                let domain = self.parse_domain()?;
                let id = if self.eat(',') {
                    self.parse_ident()?
                } else {
                    String::new()
                };
                self.eat('>').then(|| Type::semantic(domain, id))
            }
            _ => None,
        }
    }
}
