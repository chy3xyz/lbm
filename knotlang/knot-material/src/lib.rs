#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Material domain modeling (ARCH-003 §6.4).
//!
//! Materials represent objective objects, physical resources and observable
//! state. Descriptive text never becomes a verified fact automatically.

use std::collections::HashSet;

use knot_diagnostics::Span;
use knot_types::{NodeId, SemanticTypeId, Type};

/// Mutability of a material property.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mutability {
    /// Immutable after declaration.
    Immutable,
    /// Explicitly mutable state.
    Mutable,
}

/// Typed property of a material node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaterialProperty {
    /// Stable property identifier.
    pub property_id: String,
    /// Type of the property value.
    pub value_type: Type,
    /// Explicit mutability declaration.
    pub mutability: Mutability,
}

/// Explicit declared state of a material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MaterialState {
    /// No state was declared; H1 must reject this material.
    Undeclared,
    /// Named declared state.
    Declared(String),
}

impl MaterialState {
    /// True when a state name was explicitly declared.
    pub fn is_declared(&self) -> bool {
        matches!(self, Self::Declared(_))
    }
}

/// Provenance of an external resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    /// Identifier of the external source.
    pub source: String,
    /// Human-readable provenance description.
    pub description: String,
}

/// A material-domain semantic node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaterialNode {
    /// Stable node identity.
    pub id: NodeId,
    /// Semantic type identity.
    pub type_id: SemanticTypeId,
    /// Typed properties.
    pub properties: Vec<MaterialProperty>,
    /// Explicitly declared state.
    pub state: MaterialState,
    /// Optional external-resource provenance.
    pub provenance: Option<Provenance>,
    /// Effect bits required to observe or mutate this material.
    pub effects: u64,
    /// Source span of the declaration.
    pub span: Span,
}

impl MaterialNode {
    /// True when every property has a unique identifier and a legal type, and
    /// a state is declared (H1).
    pub fn has_valid_structure(&self) -> bool {
        let mut ids = HashSet::new();
        self.state.is_declared()
            && !self.type_id.0.is_empty()
            && self.properties.iter().all(|property| {
                !property.property_id.is_empty()
                    && property.value_type.is_lbm_executable()
                    && ids.insert(property.property_id.as_str())
            })
    }

    /// True when this material refers to an external resource (§6.4).
    pub fn declares_external_resource(&self) -> bool {
        self.provenance.is_some() || self.effects != 0
    }
}
