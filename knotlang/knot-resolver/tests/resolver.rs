use std::collections::HashSet;

use knot_ast::{
    HarmonyDecl, HarmonyKind, ImportDecl, Item, MaterialDecl, MeaningDecl, Module, ModuleHeader,
    SymbolDecl, TypeDecl, Word,
};
use knot_diagnostics::{Diagnostic, DiagnosticCode, Span};
use knot_resolver::{
    NodeKind, Resolution, check_import, register_type_decl, resolve, resolve_module_header,
    resolve_with_imports,
};

fn word(text: &str) -> Word {
    Word {
        text: text.into(),
        span: Span::default(),
    }
}

fn import(path: &str) -> ImportDecl {
    ImportDecl {
        path: path.into(),
        path_span: Span::default(),
        span: Span::default(),
    }
}

fn type_decl(name: &str) -> TypeDecl {
    TypeDecl {
        name: word(name),
        fields: Vec::new(),
        variants: Vec::new(),
        span: Span::default(),
    }
}

fn header(name: &str) -> ModuleHeader {
    ModuleHeader {
        name: name.into(),
        name_span: Span::default(),
        effects: Vec::new(),
        capabilities: Vec::new(),
        budget: None,
        span: Span::default(),
    }
}

fn module(items: Vec<Item>) -> Module {
    Module {
        header: header("demo"),
        items,
        span: Span::default(),
        imports: Vec::new(),
        type_decls: Vec::new(),
    }
}

fn material(name: &str) -> Item {
    Item::Material(MaterialDecl {
        name: word(name),
        properties: Vec::new(),
        state: None,
        effects: Vec::new(),
        span: Span::default(),
        provenance: None,
        type_expr: None,
    })
}

fn symbol(name: &str, source: Option<&str>) -> Item {
    Item::Symbol(SymbolDecl {
        name: word(name),
        representation: word("Scalar"),
        source: source.map(word),
        properties: Vec::new(),
        span: Span::default(),
        type_expr: None,
    })
}

fn meaning(name: &str, scope: &str) -> Item {
    Item::Meaning(MeaningDecl {
        name: word(name),
        intent: String::new(),
        intent_span: Span::default(),
        scope: word(scope),
        scope_span: None,
        priority: 0,
        authority: word("Declared"),
        evidence: Vec::new(),
        conditions: Vec::new(),
        conditions_span: None,
        span: Span::default(),
        authority_kind: Some("Declared".into()),
        authorized_by: None,
        authorized_by_span: None,
        require_runtime_check: false,
        require_runtime_check_span: None,
    })
}

fn harmony(kind: HarmonyKind, source: &str, target: &str) -> Item {
    Item::Harmony(HarmonyDecl {
        kind,
        source: word(source),
        target: word(target),
        mapping: None,
        mapping_span: None,
        condition: None,
        condition_span: None,
        span: Span::default(),
    })
}

fn error_codes(diagnostics: &[Diagnostic]) -> Vec<DiagnosticCode> {
    diagnostics.iter().map(|item| item.code).collect()
}

#[test]
fn duplicate_declaration_reports_k201() {
    let (resolution, diagnostics) = resolve(&module(vec![material("file"), material("file")]));
    assert_eq!(error_codes(&diagnostics), vec![DiagnosticCode::K201]);
    assert!(diagnostics[0].message.contains("duplicate declaration"));
    assert_eq!(resolution.node("file"), Some(NodeKind::Material));
    assert_eq!(resolution.nodes.len(), 1);
}

#[test]
fn dangling_symbol_source_reports_k201() {
    let (_, diagnostics) = resolve(&module(vec![symbol("repr", Some("missing"))]));
    assert_eq!(error_codes(&diagnostics), vec![DiagnosticCode::K201]);
    assert!(diagnostics[0].message.contains("missing"));

    let (_, diagnostics) = resolve(&module(vec![
        material("file"),
        symbol("repr", Some("file")),
    ]));
    assert!(diagnostics.is_empty());
}

#[test]
fn meaning_scope_must_reference_declared_node() {
    let (_, diagnostics) = resolve(&module(vec![meaning("goal", "unknown")]));
    assert_eq!(error_codes(&diagnostics), vec![DiagnosticCode::K201]);
    assert!(diagnostics[0].message.contains("scope"));

    let (_, diagnostics) = resolve(&module(vec![material("file"), meaning("goal", "file")]));
    assert!(diagnostics.is_empty());
}

#[test]
fn harmony_endpoint_types_are_checked() {
    let (_, diagnostics) = resolve(&module(vec![
        material("file"),
        symbol("repr", Some("file")),
        meaning("goal", "file"),
        harmony(HarmonyKind::MaterialSymbol, "file", "repr"),
        harmony(HarmonyKind::SymbolMeaning, "repr", "goal"),
        harmony(HarmonyKind::MaterialMeaning, "file", "goal"),
        harmony(HarmonyKind::CrossSource, "file", "goal"),
    ]));
    assert!(diagnostics.is_empty(), "{diagnostics:?}");

    let (_, diagnostics) = resolve(&module(vec![
        material("file"),
        symbol("repr", None),
        meaning("goal", "file"),
        harmony(HarmonyKind::MaterialSymbol, "repr", "file"),
        harmony(HarmonyKind::CrossSource, "file", "ghost"),
    ]));
    assert_eq!(
        error_codes(&diagnostics),
        vec![
            DiagnosticCode::K201,
            DiagnosticCode::K201,
            DiagnosticCode::K201,
        ]
    );
    assert!(diagnostics.iter().any(|d| d.message.contains("source")));
    assert!(diagnostics.iter().any(|d| d.message.contains("target")));
    assert!(diagnostics.iter().any(|d| d.message.contains("ghost")));
}

#[test]
fn imports_reject_duplicates_and_unknown_modules() {
    let known: HashSet<String> = ["core".into(), "math".into()].into_iter().collect();
    let imports = [import("core"), import("core"), import("ghost")];
    let mut resolution = Resolution::default();
    let diagnostics = resolve_module_header(&header("demo"), &imports, &mut resolution, &known);
    assert_eq!(
        error_codes(&diagnostics),
        vec![DiagnosticCode::K201, DiagnosticCode::K201,]
    );
    assert!(diagnostics[0].message.contains("duplicate import"));
    assert!(diagnostics[1].message.contains("unknown module"));
    assert_eq!(resolution.imports, vec!["core".to_string()]);
    assert!(resolution.has_import("core"));
    assert!(!resolution.has_import("ghost"));

    let valid = [import("core"), import("math")];
    let mut resolution = Resolution::default();
    let diagnostics = resolve_module_header(&header("demo"), &valid, &mut resolution, &known);
    assert!(diagnostics.is_empty());
    assert_eq!(
        resolution.imports,
        vec!["core".to_string(), "math".to_string()]
    );

    let mut with_module = module(vec![material("file")]);
    with_module.imports = valid.to_vec();
    let (resolution, diagnostics) = resolve_with_imports(&with_module, &valid, &known);
    assert!(diagnostics.is_empty());
    assert_eq!(resolution.node("file"), Some(NodeKind::Material));
    assert_eq!(resolution.imports.len(), 2);
}

#[test]
fn type_decls_are_collected_and_duplicates_reported() {
    let mut with_module = module(vec![material("file")]);
    with_module.type_decls = vec![type_decl("Amount"), type_decl("Amount")];
    let (resolution, diagnostics) = resolve(&with_module);
    assert_eq!(error_codes(&diagnostics), vec![DiagnosticCode::K201]);
    assert_eq!(resolution.type_decls, vec!["Amount".to_string()]);
    assert!(resolution.has_type_decl("Amount"));
}

#[test]
fn check_import_and_type_decl_helpers_report_k201() {
    let known: HashSet<String> = ["core".into()].into_iter().collect();
    let seen: HashSet<String> = ["core".into()].into_iter().collect();
    // Without a module whitelist, a fresh import is accepted.
    assert_eq!(check_import("math", &HashSet::new(), &seen, None), None);
    // With a whitelist, an unlisted module is rejected.
    assert_eq!(
        check_import("math", &known, &seen, None).map(|diagnostic| diagnostic.code),
        Some(DiagnosticCode::K201)
    );
    assert_eq!(
        check_import("core", &known, &seen, None).map(|diagnostic| diagnostic.code),
        Some(DiagnosticCode::K201)
    );
    assert_eq!(
        check_import("ghost", &known, &seen, None).map(|diagnostic| diagnostic.code),
        Some(DiagnosticCode::K201)
    );
    assert_eq!(
        check_import("  ", &known, &seen, None).map(|diagnostic| diagnostic.code),
        Some(DiagnosticCode::K201)
    );

    let mut resolution = Resolution::default();
    assert!(register_type_decl(&mut resolution, "Amount", None).is_none());
    assert!(resolution.has_type_decl("Amount"));
    assert_eq!(
        register_type_decl(&mut resolution, "Amount", None).map(|diagnostic| diagnostic.code),
        Some(DiagnosticCode::K201)
    );
}
