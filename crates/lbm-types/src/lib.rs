//! `lbm-types`: the LBM 0.1 type system.
//!
//! A type is `Shape + Structure + SemanticTag + Unit + Invariant`. Structural
//! shape lives in [`TypeKind`]; semantic annotations live in separate fields so
//! that later passes (resource analysis, semantic search, ABI checks) can use
//! structured data instead of parsing strings.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use lbm_core::TypeId;

/// Structural shape of a value. Any type that refers to another type does so by
/// index into the module's [`TypeTable`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TypeKind {
    /// The unit type (no value).
    Unit,
    /// Boolean.
    Bool,
    /// Unsigned 8-bit integer.
    U8,
    /// Unsigned 16-bit integer.
    U16,
    /// Unsigned 32-bit integer.
    U32,
    /// Unsigned 64-bit integer.
    U64,
    /// Signed 8-bit integer.
    I8,
    /// Signed 16-bit integer.
    I16,
    /// Signed 32-bit integer.
    I32,
    /// Signed 64-bit integer.
    I64,
    /// 32-bit IEEE 754 float.
    F32,
    /// 64-bit IEEE 754 float.
    F64,
    /// Byte string.
    Bytes {
        /// Optional maximum length in bytes.
        max_len: Option<u32>,
    },
    /// UTF-8 string.
    String {
        /// Optional maximum length in bytes.
        max_len: Option<u32>,
    },
    /// Fixed-shape array of `element`.
    Array {
        /// Element type id.
        element: TypeId,
        /// Optional maximum number of elements.
        max_len: Option<u32>,
    },
    /// Tuple of field types.
    Tuple {
        /// Field type ids in order.
        fields: Vec<TypeId>,
    },
    /// Optional value of `inner`.
    Option {
        /// Wrapped type id.
        inner: TypeId,
    },
    /// Result with success `ok` and error `err` types.
    Result {
        /// Success type id.
        ok: TypeId,
        /// Error type id.
        err: TypeId,
    },
    /// 256-bit hash value.
    Hash256,
}

impl TypeKind {
    /// Short structural name, e.g. `"u64"` or `"bytes"`.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Bool => "bool",
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::Bytes { .. } => "bytes",
            Self::String { .. } => "string",
            Self::Array { .. } => "array",
            Self::Tuple { .. } => "tuple",
            Self::Option { .. } => "option",
            Self::Result { .. } => "result",
            Self::Hash256 => "hash256",
        }
    }

    /// Type ids directly referenced by this kind.
    pub fn referenced_types(&self) -> Vec<TypeId> {
        match self {
            Self::Array { element, .. } => vec![*element],
            Self::Tuple { fields } => fields.clone(),
            Self::Option { inner } => vec![*inner],
            Self::Result { ok, err } => vec![*ok, *err],
            _ => Vec::new(),
        }
    }

    /// True for every signed and unsigned integer kind.
    pub fn is_integer(&self) -> bool {
        matches!(
            self,
            Self::U8
                | Self::U16
                | Self::U32
                | Self::U64
                | Self::I8
                | Self::I16
                | Self::I32
                | Self::I64
        )
    }
}

/// A single entry of the module type table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeDefinition {
    /// Structural shape.
    pub kind: TypeKind,
    /// Optional semantic tag (e.g. `Money`).
    pub semantic_tag: Option<String>,
    /// Optional unit annotation (e.g. bytes).
    pub unit: Option<String>,
    /// Free-form invariant annotations.
    pub invariants: Vec<String>,
}

impl TypeDefinition {
    /// Create a definition with no annotations.
    pub fn new(kind: TypeKind) -> Self {
        Self {
            kind,
            semantic_tag: None,
            unit: None,
            invariants: Vec::new(),
        }
    }

    /// Attach a semantic tag.
    pub fn with_semantic_tag(mut self, tag: impl Into<String>) -> Self {
        self.semantic_tag = Some(tag.into());
        self
    }

    /// Attach a unit annotation.
    pub fn with_unit(mut self, unit: impl Into<String>) -> Self {
        self.unit = Some(unit.into());
        self
    }

    /// Append an invariant annotation.
    pub fn with_invariant(mut self, invariant: impl Into<String>) -> Self {
        self.invariants.push(invariant.into());
        self
    }
}

/// Dense type table. `TypeId(i)` is the `i`-th entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypeTable {
    types: Vec<TypeDefinition>,
}

impl TypeTable {
    /// Create an empty type table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a table from existing definitions.
    pub fn from_definitions(types: Vec<TypeDefinition>) -> Self {
        Self { types }
    }

    /// Append a definition and return its new id.
    pub fn push(&mut self, definition: TypeDefinition) -> TypeId {
        let id = TypeId(self.types.len() as u32);
        self.types.push(definition);
        id
    }

    /// Look up a definition by id.
    pub fn get(&self, id: TypeId) -> Option<&TypeDefinition> {
        self.types.get(id.raw() as usize)
    }

    /// Number of definitions in the table.
    pub fn len(&self) -> usize {
        self.types.len()
    }

    /// True when the table has no definitions.
    pub fn is_empty(&self) -> bool {
        self.types.is_empty()
    }

    /// Iterate over `(id, definition)` pairs in table order.
    pub fn iter(&self) -> impl Iterator<Item = (TypeId, &TypeDefinition)> {
        self.types
            .iter()
            .enumerate()
            .map(|(index, def)| (TypeId(index as u32), def))
    }

    /// Checks that every internal type reference points at an existing entry.
    /// Returns the offending owner and target ids on failure.
    pub fn dangling_references(&self) -> Vec<(TypeId, TypeId)> {
        let mut bad = Vec::new();
        for (id, def) in self.iter() {
            for target in def.kind.referenced_types() {
                if self.get(target).is_none() {
                    bad.push((id, target));
                }
            }
        }
        bad
    }

    /// Borrow all definitions as a slice.
    pub fn as_slice(&self) -> &[TypeDefinition] {
        &self.types
    }
}
