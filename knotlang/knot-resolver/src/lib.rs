#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Symbol and module resolution for KnotLang (ARCH-003 §2.2).

use std::collections::{HashMap, HashSet};

use knot_ast::{HarmonyKind, Item, Module};
use knot_diagnostics::{Diagnostic, DiagnosticCode, RelatedDiagnostic};

/// Domain of a declared semantic node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NodeKind {
    /// Material domain node.
    Material,
    /// Symbol domain node.
    Symbol,
    /// Meaning domain node.
    Meaning,
}

impl NodeKind {
    /// Stable name of the domain.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Material => "material",
            Self::Symbol => "symbol",
            Self::Meaning => "meaning",
        }
    }
}

/// Resolved symbol table for one module.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resolution {
    /// Semantic nodes by name.
    pub nodes: HashMap<String, NodeKind>,
    /// Function names in declaration order.
    pub functions: Vec<String>,
    /// Declared effect names.
    pub effects: HashSet<String>,
    /// Number of declared capability grants.
    pub capability_count: usize,
}

impl Resolution {
    /// Look up a semantic node by name.
    pub fn node(&self, name: &str) -> Option<NodeKind> {
        self.nodes.get(name).copied()
    }

    /// True when a function with `name` is declared in this module.
    pub fn has_function(&self, name: &str) -> bool {
        self.functions.iter().any(|item| item == name)
    }
}

/// Resolve all declarations and cross-references in `module`.
pub fn resolve(module: &Module) -> (Resolution, Vec<Diagnostic>) {
    let mut resolution = Resolution::default();
    let mut diagnostics = Vec::new();
    fn insert_node(
        resolution: &mut Resolution,
        diagnostics: &mut Vec<Diagnostic>,
        name: &str,
        kind: NodeKind,
        span: knot_diagnostics::Span,
    ) {
        if let Some(previous) = resolution.nodes.insert(name.to_string(), kind) {
            diagnostics.push(
                Diagnostic::error(
                    DiagnosticCode::K201,
                    format!("duplicate declaration of `{name}`"),
                    Some(span),
                )
                .with_related(RelatedDiagnostic {
                    code: DiagnosticCode::K201,
                    message: format!("previous `{name}` is a {} node", previous.as_str()),
                    span: None,
                }),
            );
        }
    }

    for effect in &module.header.effects {
        resolution.effects.insert(effect.text.clone());
    }
    resolution.capability_count = module.header.capabilities.len();

    for item in &module.items {
        match item {
            Item::Material(decl) => insert_node(
                &mut resolution,
                &mut diagnostics,
                &decl.name.text,
                NodeKind::Material,
                decl.name.span,
            ),
            Item::Symbol(decl) => insert_node(
                &mut resolution,
                &mut diagnostics,
                &decl.name.text,
                NodeKind::Symbol,
                decl.name.span,
            ),
            Item::Meaning(decl) => insert_node(
                &mut resolution,
                &mut diagnostics,
                &decl.name.text,
                NodeKind::Meaning,
                decl.name.span,
            ),
            Item::Function(decl) => {
                if resolution.has_function(&decl.name.text) {
                    diagnostics.push(Diagnostic::error(
                        DiagnosticCode::K201,
                        format!("duplicate function `{}`", decl.name.text),
                        Some(decl.name.span),
                    ));
                } else {
                    resolution.functions.push(decl.name.text.clone());
                }
            }
            Item::Harmony(_) => {}
        }
    }

    for item in &module.items {
        match item {
            Item::Symbol(decl) => {
                if let Some(source) = &decl.source {
                    if resolution.node(&source.text) != Some(NodeKind::Material) {
                        diagnostics.push(Diagnostic::error(
                            DiagnosticCode::K201,
                            format!(
                                "symbol `{}` source `{}` is not a declared material",
                                decl.name.text, source.text
                            ),
                            Some(source.span),
                        ));
                    }
                }
            }
            Item::Meaning(decl) => {
                if resolution.node(&decl.scope.text).is_none() {
                    diagnostics.push(Diagnostic::error(
                        DiagnosticCode::K201,
                        format!(
                            "meaning `{}` scope `{}` is not a declared node",
                            decl.name.text, decl.scope.text
                        ),
                        Some(decl.scope.span),
                    ));
                }
            }
            Item::Harmony(decl) => {
                check_harmony_refs(decl, &resolution, &mut diagnostics);
            }
            _ => {}
        }
    }

    (resolution, diagnostics)
}

fn check_harmony_refs(
    decl: &knot_ast::HarmonyDecl,
    resolution: &Resolution,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let expected = match decl.kind {
        HarmonyKind::MaterialSymbol => Some((NodeKind::Material, NodeKind::Symbol)),
        HarmonyKind::SymbolMeaning => Some((NodeKind::Symbol, NodeKind::Meaning)),
        HarmonyKind::MaterialMeaning => Some((NodeKind::Material, NodeKind::Meaning)),
        HarmonyKind::CrossSource => None,
    };
    if let Some((src_kind, tgt_kind)) = expected {
        if resolution.node(&decl.source.text) != Some(src_kind) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::K201,
                format!(
                    "`{}` source `{}` must be a {} node",
                    decl.kind.as_str(),
                    decl.source.text,
                    src_kind.as_str()
                ),
                Some(decl.source.span),
            ));
        }
        if resolution.node(&decl.target.text) != Some(tgt_kind) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::K201,
                format!(
                    "`{}` target `{}` must be a {} node",
                    decl.kind.as_str(),
                    decl.target.text,
                    tgt_kind.as_str()
                ),
                Some(decl.target.span),
            ));
        }
    } else {
        for endpoint in [&decl.source, &decl.target] {
            if resolution.node(&endpoint.text).is_none() {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::K201,
                    format!("unknown node `{}` in cross_source relation", endpoint.text),
                    Some(endpoint.span),
                ));
            }
        }
    }
}
