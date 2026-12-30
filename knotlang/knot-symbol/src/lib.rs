#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Symbol domain modeling (ARCH-003 §6.5).
//!
//! Symbols represent representations of materials or other information. A
//! mapping to a material is never automatically a real-world fact.

use knot_diagnostics::Span;
use knot_types::{NodeId, SemanticTypeId, Type};

/// Kind of representation used by a symbol node.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RepresentationKind {
    /// Single scalar value.
    Scalar,
    /// One-dimensional vector.
    Vector,
    /// Two-dimensional matrix.
    Matrix,
    /// Higher-order tensor.
    Tensor,
    /// Graph structure.
    Graph,
    /// Textual representation.
    Text,
    /// Image representation.
    Image,
    /// Audio representation.
    Audio,
    /// Structured data record.
    StructuredData,
    /// Custom named representation.
    Custom(String),
}

impl RepresentationKind {
    /// Parse a declared representation name.
    pub fn parse_name(name: &str) -> Option<Self> {
        Some(match name {
            "Scalar" => Self::Scalar,
            "Vector" => Self::Vector,
            "Matrix" => Self::Matrix,
            "Tensor" => Self::Tensor,
            "Graph" => Self::Graph,
            "Text" => Self::Text,
            "Image" => Self::Image,
            "Audio" => Self::Audio,
            "StructuredData" => Self::StructuredData,
            other => Self::Custom(other.to_string()),
        })
    }
}

/// Typed property of a symbol node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolProperty {
    /// Property identifier.
    pub property_id: String,
    /// Property value type.
    pub value_type: Type,
}

/// A symbol-domain semantic node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolNode {
    /// Stable node identity.
    pub id: NodeId,
    /// Semantic type identity.
    pub type_id: SemanticTypeId,
    /// Explicit representation kind.
    pub representation: RepresentationKind,
    /// Optional declared source node.
    pub source: Option<NodeId>,
    /// Typed properties.
    pub properties: Vec<SymbolProperty>,
    /// Source span of the declaration.
    pub span: Span,
}

impl SymbolNode {
    /// True when the representation is declared and every property is typed.
    pub fn has_valid_structure(&self) -> bool {
        !self.type_id.0.is_empty()
            && self.properties.iter().all(|property| {
                !property.property_id.is_empty() && property.value_type.is_lbm_executable()
            })
    }
}
