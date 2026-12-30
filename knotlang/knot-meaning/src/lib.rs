#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Meaning domain modeling (ARCH-003 §6.6).
//!
//! Meanings express intent, goals, constraints and authorization. Intent is
//! never a fact and never a source of authority by itself.

use knot_diagnostics::Span;
use knot_types::{NodeId, SemanticTypeId};

/// Goal of an intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Goal {
    /// Declared natural-language description (documentation only).
    pub description: String,
}

/// Scope of an intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentScope {
    /// Declared target node id.
    pub target: NodeId,
}

/// Priority of an intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Priority(pub u32);

/// Intent with an explicit scope and priority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    /// Goal description.
    pub goal: Goal,
    /// Explicit scope of application.
    pub scope: IntentScope,
    /// Declared priority.
    pub priority: Priority,
}

/// Source of authority for a meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MeaningAuthority {
    /// Declared by the author; never an authorization for side effects.
    Declared,
    /// Derived by reasoning; never upgraded to authorization automatically.
    Derived,
    /// Authorized through an explicit external grant.
    Authorized,
    /// Verified through a prescribed verification workflow.
    ///
    /// The compiler MUST NOT assign this value from natural-language text.
    Verified,
}

impl MeaningAuthority {
    /// Stable spelling of the authority level.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Declared => "Declared",
            Self::Derived => "Derived",
            Self::Authorized => "Authorized",
            Self::Verified => "Verified",
        }
    }

    /// Parse a declared authority level.
    pub fn parse_name(name: &str) -> Option<Self> {
        Some(match name {
            "Declared" => Self::Declared,
            "Derived" => Self::Derived,
            "Authorized" => Self::Authorized,
            "Verified" => Self::Verified,
            _ => return None,
        })
    }

    /// True when this authority asserts an explicit external authorization
    /// grant that must be traceable to a declared capability (§6.6 / H3).
    ///
    /// Natural-language condition text never substitutes for such a grant.
    pub const fn requires_external_grant(self) -> bool {
        matches!(self, Self::Authorized)
    }
}

/// Condition that must hold for a meaning to apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeaningCondition {
    /// Declared condition text.
    pub description: String,
}

/// Evidence policy required by a meaning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidencePolicy {
    /// Effect bits the evidence policy permits when checking this meaning.
    pub allowed_effects: u64,
    /// Whether runtime evidence is required.
    pub require_runtime_check: bool,
}

/// A meaning-domain semantic node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeaningNode {
    /// Stable node identity.
    pub id: NodeId,
    /// Semantic type identity.
    pub type_id: SemanticTypeId,
    /// Declared intent.
    pub intent: Intent,
    /// Explicit conditions for the meaning.
    pub conditions: Vec<MeaningCondition>,
    /// Declared authority source.
    pub authority: MeaningAuthority,
    /// Evidence policy.
    pub evidence_policy: EvidencePolicy,
    /// Source span of the declaration.
    pub span: Span,
}

impl MeaningNode {
    /// True when the meaning has an explicit goal, scope, conditions and a
    /// compiler-assignable authority (never `Verified`).
    pub fn has_valid_structure(&self) -> bool {
        !self.intent.goal.description.is_empty()
            && !self.intent.scope.target.0.is_empty()
            && !self.conditions.is_empty()
            && self.authority != MeaningAuthority::Verified
    }
}
