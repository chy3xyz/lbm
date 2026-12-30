#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Symbol and module resolution for KnotLang (ARCH-003 §2.2).

use std::collections::{HashMap, HashSet};

use knot_ast::{HarmonyKind, ImportDecl, Item, Module, ModuleHeader};
use knot_diagnostics::{Diagnostic, DiagnosticCode, RelatedDiagnostic, Span};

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
    /// Imported module names in declaration order (§4.3).
    pub imports: Vec<String>,
    /// Declared type names in declaration order (§4.3, §5).
    pub type_decls: Vec<String>,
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

    /// True when `name` is an imported module of this module.
    pub fn has_import(&self, name: &str) -> bool {
        self.imports.iter().any(|item| item == name)
    }

    /// True when `name` is a declared type in this module.
    pub fn has_type_decl(&self, name: &str) -> bool {
        self.type_decls.iter().any(|item| item == name)
    }
}

/// Check one import target for duplicate or unknown module names (K201).
///
/// An empty `known_modules` catalog disables the unknown-module check while
/// still rejecting empty and duplicate imports.
pub fn check_import(
    name: &str,
    known_modules: &HashSet<String>,
    seen: &HashSet<String>,
    span: Option<Span>,
) -> Option<Diagnostic> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Some(Diagnostic::error(
            DiagnosticCode::K201,
            "empty import module name",
            span,
        ));
    }
    if seen.contains(trimmed) {
        return Some(Diagnostic::error(
            DiagnosticCode::K201,
            format!("duplicate import of `{trimmed}`"),
            span,
        ));
    }
    if !known_modules.is_empty() && !known_modules.contains(trimmed) {
        return Some(Diagnostic::error(
            DiagnosticCode::K201,
            format!("unknown module `{trimmed}` in import"),
            span,
        ));
    }
    None
}

/// Resolve import declarations into `resolution.imports`, reporting K201 diagnostics.
pub fn resolve_imports(
    imports: &[ImportDecl],
    resolution: &mut Resolution,
    known_modules: &HashSet<String>,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut seen: HashSet<String> = resolution.imports.iter().cloned().collect();
    for import in imports {
        let name = import.path.trim();
        match check_import(name, known_modules, &seen, Some(import.path_span)) {
            Some(diagnostic) => diagnostics.push(diagnostic),
            None => {
                seen.insert(name.to_string());
                resolution.imports.push(name.to_string());
            }
        }
    }
    diagnostics
}

/// Resolve module-level header declarations and imports (§4.3).
pub fn resolve_module_header(
    header: &ModuleHeader,
    imports: &[ImportDecl],
    resolution: &mut Resolution,
    known_modules: &HashSet<String>,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    if header.name.trim().is_empty() {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::K201,
            "missing module name",
            Some(header.name_span),
        ));
    }
    for effect in &header.effects {
        resolution.effects.insert(effect.text.clone());
    }
    resolution.capability_count = header.capabilities.len();
    diagnostics.append(&mut resolve_imports(imports, resolution, known_modules));
    diagnostics
}

/// Register a declared type name, reporting K201 on empty or duplicate names.
pub fn register_type_decl(
    resolution: &mut Resolution,
    name: &str,
    span: Option<Span>,
) -> Option<Diagnostic> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Some(Diagnostic::error(
            DiagnosticCode::K201,
            "empty type declaration name",
            span,
        ));
    }
    if resolution.has_type_decl(trimmed) || resolution.node(trimmed).is_some() {
        return Some(Diagnostic::error(
            DiagnosticCode::K201,
            format!("duplicate declaration of type `{trimmed}`"),
            span,
        ));
    }
    resolution.type_decls.push(trimmed.to_string());
    None
}

/// Resolve all declarations and cross-references in `module`.
pub fn resolve(module: &Module) -> (Resolution, Vec<Diagnostic>) {
    resolve_with_imports(module, &module.imports, &HashSet::new())
}

/// Resolve `module` together with its import declarations and module catalog.
pub fn resolve_with_imports(
    module: &Module,
    imports: &[ImportDecl],
    known_modules: &HashSet<String>,
) -> (Resolution, Vec<Diagnostic>) {
    let mut resolution = Resolution::default();
    let mut diagnostics =
        resolve_module_header(&module.header, imports, &mut resolution, known_modules);
    resolve_items(module, &mut resolution, &mut diagnostics);
    (resolution, diagnostics)
}

fn resolve_items(module: &Module, resolution: &mut Resolution, diagnostics: &mut Vec<Diagnostic>) {
    for decl in &module.type_decls {
        if let Some(diagnostic) =
            register_type_decl(resolution, &decl.name.text, Some(decl.name.span))
        {
            diagnostics.push(diagnostic);
        }
    }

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

    for item in &module.items {
        match item {
            Item::Material(decl) => insert_node(
                resolution,
                diagnostics,
                &decl.name.text,
                NodeKind::Material,
                decl.name.span,
            ),
            Item::Symbol(decl) => insert_node(
                resolution,
                diagnostics,
                &decl.name.text,
                NodeKind::Symbol,
                decl.name.span,
            ),
            Item::Meaning(decl) => insert_node(
                resolution,
                diagnostics,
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
                check_harmony_refs(decl, resolution, diagnostics);
            }
            _ => {}
        }
    }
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
