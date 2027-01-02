//! Semantic analysis coverage for imports, type declarations, provenance,
//! meaning authorization, structured types and precise diagnostic spans.

use std::collections::HashSet;

use knot_ast::{
    CapabilityDecl, Expr, FunctionDecl, HarmonyDecl, HarmonyKind, ImportDecl, Item, MaterialDecl,
    MeaningDecl, Module, ModuleHeader, ParamDecl, PropertyDecl, ProvenanceDecl, Stmt, SymbolDecl,
    TypeDecl, TypeExpr, TypeExpression, TypeFieldDecl, TypeVariantDecl, Word,
};
use knot_diagnostics::{DiagnosticCode, Span};
use knot_harmony::HarmonyCheck;
use knot_meaning::MeaningAuthority;
use knot_sema::{SemaConfig, analyze, analyze_with_imports};
use knot_types::Type;

fn span(start: u32, end: u32) -> Span {
    Span {
        start,
        end,
        ..Span::default()
    }
}

fn word(text: &str, span: Span) -> Word {
    Word {
        text: text.into(),
        span,
    }
}

fn legacy_type(name: &str, span: Span) -> TypeExpr {
    TypeExpr {
        name: name.into(),
        structured: None,
        span,
    }
}

fn type_expr(kind: knot_ast::StructuredType, span: Span) -> TypeExpression {
    TypeExpression { kind, span }
}

fn base(name: &str, span: Span) -> TypeExpression {
    type_expr(knot_ast::StructuredType::Base(name.into()), span)
}

fn config() -> SemaConfig {
    SemaConfig {
        source_hash: "00".repeat(32),
        target_abi: 1,
    }
}

/// A pure, structurally complete three-source module (equivalent to hello.knot)
/// with distinct, easily asserted spans for each diagnostic site.
fn valid_module() -> Module {
    Module {
        header: ModuleHeader {
            name: "knot.sema.valid".into(),
            name_span: span(8, 24),
            effects: vec![word("PURE", span(26, 30))],
            capabilities: Vec::new(),
            budget: None,
            span: span(0, 24),
        },
        items: vec![
            Item::Material(MaterialDecl {
                name: word("Counter", span(40, 47)),
                properties: vec![PropertyDecl {
                    name: word("value", span(60, 65)),
                    ty: legacy_type("u64", span(67, 70)),
                    mutable: false,
                    span: span(60, 71),
                    type_expr: Some(base("u64", span(67, 70))),
                }],
                state: Some(word("Ready", span(80, 85))),
                effects: vec![word("PURE", span(90, 94))],
                span: span(32, 96),
                provenance: None,
                type_expr: None,
            }),
            Item::Symbol(SymbolDecl {
                name: word("CountView", span(110, 119)),
                representation: word("Scalar", span(130, 136)),
                source: Some(word("Counter", span(145, 152))),
                properties: Vec::new(),
                span: span(100, 154),
                type_expr: None,
            }),
            Item::Meaning(MeaningDecl {
                name: word("Compute", span(170, 177)),
                intent: "compute deterministic result".into(),
                intent_span: span(190, 220),
                scope: word("Counter", span(230, 237)),
                scope_span: Some(span(230, 237)),
                priority: 1,
                authority: word("Declared", span(250, 258)),
                evidence: vec![word("PURE", span(265, 269))],
                conditions: vec![word("pure state", span(280, 292))],
                conditions_span: Some(span(280, 292)),
                span: span(160, 294),
                authority_kind: Some("Declared".into()),
                authorized_by: None,
                authorized_by_span: None,
                require_runtime_check: false,
                require_runtime_check_span: None,
            }),
            Item::Harmony(HarmonyDecl {
                kind: HarmonyKind::MaterialSymbol,
                source: word("Counter", span(310, 317)),
                target: word("CountView", span(320, 329)),
                mapping: Some("scalar projection".into()),
                mapping_span: Some(span(340, 360)),
                condition: None,
                condition_span: None,
                span: span(300, 362),
            }),
            Item::Harmony(HarmonyDecl {
                kind: HarmonyKind::SymbolMeaning,
                source: word("CountView", span(380, 389)),
                target: word("Compute", span(390, 397)),
                mapping: None,
                mapping_span: None,
                condition: Some("declared intent".into()),
                condition_span: Some(span(410, 428)),
                span: span(370, 430),
            }),
            Item::Harmony(HarmonyDecl {
                kind: HarmonyKind::MaterialMeaning,
                source: word("Counter", span(450, 457)),
                target: word("Compute", span(458, 465)),
                mapping: None,
                mapping_span: None,
                condition: Some("pure state".into()),
                condition_span: Some(span(480, 492)),
                span: span(440, 494),
            }),
            Item::Function(FunctionDecl {
                name: word("main", span(510, 514)),
                type_params: Vec::new(),
                params: Vec::new(),
                returns: legacy_type("u64", span(520, 523)),
                body: vec![Stmt::Return {
                    value: Some(Expr::Int(7, span(530, 531))),
                    span: span(524, 534),
                }],
                span: span(500, 536),
                return_type_span: span(520, 523),
                return_type_explicit: true,
                type_expr: Some(base("u64", span(520, 523))),
            }),
        ],
        span: span(0, 540),
        imports: Vec::new(),
        type_decls: Vec::new(),
    }
}

fn material_mut(module: &mut Module) -> &mut MaterialDecl {
    module
        .items
        .iter_mut()
        .find_map(|item| match item {
            Item::Material(decl) => Some(decl),
            _ => None,
        })
        .expect("material declaration exists")
}

fn meaning_mut(module: &mut Module) -> &mut MeaningDecl {
    module
        .items
        .iter_mut()
        .find_map(|item| match item {
            Item::Meaning(decl) => Some(decl),
            _ => None,
        })
        .expect("meaning declaration exists")
}

fn harmony_mut(module: &mut Module, kind: HarmonyKind) -> &mut HarmonyDecl {
    module
        .items
        .iter_mut()
        .find_map(|item| match item {
            Item::Harmony(decl) if decl.kind == kind => Some(decl),
            _ => None,
        })
        .expect("harmony declaration")
}

fn function_mut(module: &mut Module) -> &mut FunctionDecl {
    module
        .items
        .iter_mut()
        .find_map(|item| match item {
            Item::Function(decl) => Some(decl),
            _ => None,
        })
        .expect("function declaration exists")
}

fn import(path: &str, path_span: Span) -> ImportDecl {
    ImportDecl {
        path: path.into(),
        path_span,
        span: Span {
            start: path_span.start.saturating_sub(7),
            end: path_span.end + 1,
            ..Span::default()
        },
    }
}

#[test]
fn valid_reference_module_has_no_sema_diagnostics() {
    let outcome = analyze(&valid_module(), &config());
    assert!(
        outcome.diagnostics.is_empty(),
        "clean module must not emit diagnostics: {:?}",
        outcome.diagnostics
    );
    assert!(outcome.harmony.as_ref().is_some_and(|result| result.passed));
}

#[test]
fn imports_reject_duplicates_and_empty_paths_with_k201() {
    let mut module = valid_module();
    module.imports = vec![
        import("knot.core", span(10, 20)),
        import("knot.core", span(21, 31)),
        import("   ", span(32, 37)),
    ];
    let outcome = analyze(&module, &config());
    assert_eq!(outcome.diagnostics.len(), 2, "{:?}", outcome.diagnostics);
    assert!(
        outcome
            .diagnostics
            .iter()
            .all(|d| d.code == DiagnosticCode::K201)
    );
    let duplicate = outcome
        .diagnostics
        .iter()
        .find(|d| d.message.contains("duplicate import"))
        .expect("duplicate import K201");
    assert_eq!(duplicate.span, Some(span(21, 31)));
    let empty = outcome
        .diagnostics
        .iter()
        .find(|d| d.message.contains("empty import"))
        .expect("empty import K201");
    assert_eq!(empty.span, Some(span(32, 37)));
}

#[test]
fn analyze_with_imports_accepts_known_and_rejects_unknown_modules() {
    let known: HashSet<String> = ["knot.core".into(), "knot.math".into()]
        .into_iter()
        .collect();
    let mut module = valid_module();
    module.imports = vec![
        import("knot.core", span(10, 20)),
        import("knot.math", span(21, 32)),
    ];
    let legal = analyze_with_imports(&module, &config(), &known);
    assert!(
        legal.diagnostics.is_empty(),
        "known imports must be accepted: {:?}",
        legal.diagnostics
    );

    module.imports.push(import("knot.ghost", span(33, 45)));
    let unknown = analyze_with_imports(&module, &config(), &known);
    let diagnostic = unknown
        .diagnostics
        .iter()
        .find(|d| d.message.contains("unknown module"))
        .expect("unknown module K201");
    assert_eq!(diagnostic.code, DiagnosticCode::K201);
    assert_eq!(diagnostic.span, Some(span(33, 45)));
}

#[test]
fn type_declarations_reject_duplicates_and_empty_names_with_k201() {
    let mut module = valid_module();
    module.type_decls = vec![
        TypeDecl {
            name: word("Point", span(20, 25)),
            fields: vec![TypeFieldDecl {
                name: word("x", span(30, 31)),
                ty: base("u64", span(33, 36)),
                span: span(30, 37),
            }],
            variants: Vec::new(),
            span: span(10, 40),
        },
        TypeDecl {
            name: word("Point", span(50, 55)),
            fields: Vec::new(),
            variants: Vec::new(),
            span: span(45, 58),
        },
        TypeDecl {
            name: word("   ", span(60, 63)),
            fields: Vec::new(),
            variants: Vec::new(),
            span: span(59, 65),
        },
    ];
    let outcome = analyze(&module, &config());
    let k201: Vec<_> = outcome
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::K201)
        .collect();
    assert_eq!(k201.len(), 2, "{:?}", outcome.diagnostics);
    assert_eq!(k201[0].span, Some(span(50, 55)));
    assert_eq!(k201[1].span, Some(span(60, 63)));
}

#[test]
fn provenance_reaches_material_node_and_satisfies_h1() {
    let mut module = valid_module();
    module.header.effects = vec![word("FS_READ", span(26, 33))];
    module.header.capabilities = vec![CapabilityDecl {
        id: word("cap-read", span(100, 108)),
        id_span: span(100, 108),
        operation: word("FILE_READ", span(110, 119)),
        resource: word("fs:///tmp/data", span(120, 134)),
        resource_span: Some(span(120, 134)),
        quota: 1,
        scope: None,
        expiry: None,
        delegation_policy: None,
        revocation_id: None,
        authorization_source: None,
        span: span(95, 136),
    }];
    let material = material_mut(&mut module);
    material.effects = vec![word("FS_READ", span(90, 97))];
    material.provenance = Some(ProvenanceDecl {
        source: "fs:///tmp/data".into(),
        source_span: span(140, 154),
        description: "external counter state".into(),
        description_span: span(155, 178),
        span: span(130, 180),
    });
    meaning_mut(&mut module).evidence = vec![word("FS_READ", span(265, 272))];

    let outcome = analyze(&module, &config());
    assert!(
        !outcome
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K401),
        "complete provenance with capability must satisfy H1: {:?}",
        outcome.diagnostics
    );
    let ksir = outcome.ksir.as_ref().expect("ksir");
    let provenance = ksir.materials[0]
        .provenance
        .as_ref()
        .expect("material provenance");
    assert_eq!(provenance.source, "fs:///tmp/data");
    assert_eq!(provenance.description, "external counter state");
    assert_eq!(
        outcome
            .harmony
            .as_ref()
            .expect("harmony")
            .statuses
            .iter()
            .find(|(check, _)| *check == HarmonyCheck::MaterialValidity)
            .map(|(_, status)| *status),
        Some(knot_harmony::HarmonyStatus::Valid)
    );
}

fn external_module() -> Module {
    let mut module = valid_module();
    module.header.effects = vec![word("FS_READ", span(26, 33))];
    module.header.capabilities = vec![CapabilityDecl {
        id: word("operator-1", span(100, 110)),
        id_span: span(100, 110),
        operation: word("FILE_READ", span(112, 121)),
        resource: word("fs:///tmp/data", span(122, 136)),
        resource_span: Some(span(122, 136)),
        quota: 1,
        scope: None,
        expiry: None,
        delegation_policy: None,
        revocation_id: None,
        authorization_source: None,
        span: span(96, 138),
    }];
    let material = material_mut(&mut module);
    material.effects = vec![word("FS_READ", span(90, 97))];
    material.provenance = Some(ProvenanceDecl {
        source: "fs:///tmp/data".into(),
        source_span: span(140, 154),
        description: "external counter state".into(),
        description_span: span(155, 178),
        span: span(130, 180),
    });
    let meaning = meaning_mut(&mut module);
    meaning.evidence = vec![word("FS_READ", span(265, 272))];
    meaning.authority = word("Authorized", span(250, 260));
    meaning.authority_kind = Some("Authorized".into());
    meaning.authorized_by = Some("operator-1".into());
    meaning.authorized_by_span = Some(span(295, 307));
    meaning.require_runtime_check = true;
    meaning.require_runtime_check_span = Some(span(310, 332));
    module
}

#[test]
fn authority_kind_authorized_by_and_require_runtime_check_reach_ksir() {
    let outcome = analyze(&external_module(), &config());
    let ksir = outcome.ksir.as_ref().expect("ksir");
    let meaning = &ksir.meanings[0];
    assert_eq!(meaning.authority, MeaningAuthority::Authorized);
    assert!(meaning.evidence_policy.require_runtime_check);
    assert_eq!(meaning.evidence_policy.allowed_effects, 1);
    assert!(
        !outcome.diagnostics.iter().any(|d| d
            .message
            .contains("declares `Authorized` authority without a traceable capability grant")),
        "matching capability id must establish traceable authority: {:?}",
        outcome.diagnostics
    );
    assert_eq!(
        outcome
            .harmony
            .as_ref()
            .expect("harmony")
            .statuses
            .iter()
            .find(|(check, _)| *check == HarmonyCheck::MeaningValidity)
            .map(|(_, status)| *status),
        Some(knot_harmony::HarmonyStatus::Valid)
    );
}

#[test]
fn unmatched_authorized_by_is_downgraded_and_reports_k601() {
    let mut module = external_module();
    meaning_mut(&mut module).authorized_by = Some("forged-grant".into());
    let outcome = analyze(&module, &config());
    assert_eq!(
        outcome.ksir.as_ref().expect("ksir").meanings[0].authority,
        MeaningAuthority::Declared
    );
    let diagnostic = outcome
        .diagnostics
        .iter()
        .find(|d| d.message.contains("without a traceable capability grant"))
        .expect("K601 for untraceable authorized_by");
    assert_eq!(diagnostic.code, DiagnosticCode::K601);
    assert_eq!(diagnostic.span, Some(span(295, 307)));
    assert_eq!(diagnostic.related.len(), 1);
    assert_eq!(diagnostic.related[0].span, Some(span(122, 136)));
}

#[test]
fn authority_kind_derived_and_verified_and_explicit_runtime_check() {
    let mut derived = valid_module();
    meaning_mut(&mut derived).authority_kind = Some("Derived".into());
    meaning_mut(&mut derived).authority = word("Derived", span(250, 257));
    let outcome = analyze(&derived, &config());
    assert_eq!(
        outcome.ksir.as_ref().expect("ksir").meanings[0].authority,
        MeaningAuthority::Derived
    );
    assert!(outcome.diagnostics.is_empty(), "{:?}", outcome.diagnostics);

    let mut runtime = valid_module();
    meaning_mut(&mut runtime).require_runtime_check = true;
    meaning_mut(&mut runtime).require_runtime_check_span = Some(span(310, 332));
    let outcome = analyze(&runtime, &config());
    assert!(
        outcome.ksir.as_ref().expect("ksir").meanings[0]
            .evidence_policy
            .require_runtime_check
    );

    let mut verified = valid_module();
    let meaning = meaning_mut(&mut verified);
    meaning.authority = word("Verified", span(250, 258));
    meaning.authority_kind = None;
    let outcome = analyze(&verified, &config());
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K601),
        "Verified authority must be rejected: {:?}",
        outcome.diagnostics
    );
    assert_ne!(
        outcome.ksir.as_ref().expect("ksir").meanings[0].authority,
        MeaningAuthority::Verified
    );
}

#[test]
fn structured_type_expressions_parse_into_typed_ksir() {
    let mut module = valid_module();
    module.type_decls.push(TypeDecl {
        name: word("Point", span(600, 605)),
        fields: vec![
            TypeFieldDecl {
                name: word("x", span(610, 611)),
                ty: base("u64", span(613, 616)),
                span: span(610, 617),
            },
            TypeFieldDecl {
                name: word("pair", span(620, 624)),
                ty: type_expr(
                    knot_ast::StructuredType::Tuple(vec![
                        knot_ast::StructuredType::Base("u64".into()),
                        knot_ast::StructuredType::Base("bool".into()),
                    ]),
                    span(626, 638),
                ),
                span: span(620, 639),
            },
        ],
        variants: vec![TypeVariantDecl {
            name: word("Err", span(650, 653)),
            payload: Some(base("u64", span(654, 657))),
            span: span(650, 658),
        }],
        span: span(595, 660),
    });
    let material = material_mut(&mut module);
    material.properties.push(PropertyDecl {
        name: word("digest", span(70, 76)),
        ty: legacy_type("hash256", span(78, 85)),
        mutable: false,
        span: span(70, 86),
        type_expr: Some(base("hash256", span(78, 85))),
    });
    let outcome = analyze(&module, &config());
    assert!(
        outcome.diagnostics.is_empty(),
        "valid structured types must not emit diagnostics: {:?}",
        outcome.diagnostics
    );
    let ksir = outcome.ksir.as_ref().expect("ksir");
    assert_eq!(
        ksir.materials[0].properties[1].value_type,
        Type::Hash256,
        "hash256 must be parsed through Type::parse_expr"
    );
}

#[test]
fn unknown_and_non_executable_types_emit_k301_without_u64_fallback() {
    let mut module = valid_module();
    let material = material_mut(&mut module);
    material.properties.push(PropertyDecl {
        name: word("bad", span(70, 73)),
        ty: legacy_type("NoSuchType", span(75, 85)),
        mutable: false,
        span: span(70, 86),
        type_expr: Some(base("NoSuchType", span(75, 85))),
    });
    let function = function_mut(&mut module);
    function.params.push(ParamDecl {
        name: word("x", span(540, 541)),
        ty: legacy_type("Option<u64>", span(543, 554)),
        span: span(538, 555),
        type_expr: Some(type_expr(
            knot_ast::StructuredType::Option(Box::new(knot_ast::StructuredType::Base(
                "u64".into(),
            ))),
            span(543, 554),
        )),
    });
    function.returns = legacy_type("Result<u64, bytes>", span(520, 539));
    function.return_type_span = span(520, 539);
    function.type_expr = Some(type_expr(
        knot_ast::StructuredType::Result(
            Box::new(knot_ast::StructuredType::Base("u64".into())),
            Box::new(knot_ast::StructuredType::Base("bytes".into())),
        ),
        span(520, 539),
    ));

    let outcome = analyze(&module, &config());
    let k301: Vec<_> = outcome
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::K301)
        .collect();
    assert!(k301.len() >= 3, "expected K301 diagnostics: {k301:?}");
    assert!(
        k301.iter()
            .any(|d| d.span == Some(span(75, 85)) && d.message.contains("NoSuchType")),
        "unknown property type must report exact span: {k301:?}"
    );
    assert!(
        k301.iter()
            .any(|d| d.span == Some(span(543, 554)) && d.message.contains("non-executable")),
        "non-executable parameter type must report exact span: {k301:?}"
    );
    assert!(
        k301.iter()
            .any(|d| d.span == Some(span(520, 539)) && d.message.contains("non-executable")),
        "non-executable return type must report exact return_type_span: {k301:?}"
    );

    let ksir = outcome.ksir.as_ref().expect("ksir");
    let function = &ksir.functions[0];
    assert_eq!(
        function.params[0].ty,
        Type::Option(Box::new(Type::u64())),
        "structured parameter type must not silently fall back to u64"
    );
    assert_eq!(
        function.returns,
        vec![Type::Result(
            Box::new(Type::u64()),
            Box::new(Type::Primitive(knot_types::PrimitiveType::Bytes))
        )],
        "structured return type must not silently fall back to u64"
    );
    assert!(
        !ksir.materials[0]
            .properties
            .iter()
            .any(|property| property.property_id == "bad"),
        "unparseable property type must not be lowered as u64"
    );
}

#[test]
fn new_span_fields_drive_module_capability_meaning_and_harmony_diagnostics() {
    let mut module = valid_module();
    module.header.name = "   ".into();
    module.header.name_span = span(8, 24);
    module.header.capabilities = vec![CapabilityDecl {
        id: word("", span(100, 107)),
        id_span: span(100, 107),
        operation: word("FILE_READ", span(110, 119)),
        resource: word("", span(120, 130)),
        resource_span: Some(span(120, 130)),
        quota: 0,
        scope: None,
        expiry: None,
        delegation_policy: None,
        revocation_id: None,
        authorization_source: None,
        span: span(95, 132),
    }];
    let meaning = meaning_mut(&mut module);
    meaning.intent.clear();
    meaning.intent_span = span(190, 220);
    let mapping = harmony_mut(&mut module, HarmonyKind::MaterialSymbol);
    mapping.mapping = Some(String::new());
    mapping.mapping_span = Some(span(340, 360));
    let condition = harmony_mut(&mut module, HarmonyKind::SymbolMeaning);
    condition.condition = Some(String::new());
    condition.condition_span = Some(span(410, 428));
    let function = function_mut(&mut module);
    function.returns = legacy_type("f64", span(520, 523));
    function.return_type_span = span(520, 523);
    function.type_expr = Some(base("f64", span(520, 523)));

    let outcome = analyze(&module, &config());
    let expect = |code: DiagnosticCode, needle: &str, expected: Span| {
        assert!(
            outcome.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == code
                    && diagnostic.span == Some(expected)
                    && diagnostic.message.contains(needle)
            }),
            "expected {code} at {expected} containing `{needle}`: {:?}",
            outcome.diagnostics
        );
    };
    expect(DiagnosticCode::K201, "missing module name", span(8, 24));
    expect(
        DiagnosticCode::K601,
        "capability id must not be empty",
        span(100, 107),
    );
    expect(
        DiagnosticCode::K601,
        "capability resource must not be empty",
        span(120, 130),
    );
    expect(DiagnosticCode::K601, "requires effect", span(100, 107));
    expect(DiagnosticCode::K601, "non-empty intent", span(190, 220));
    expect(DiagnosticCode::K301, "non-executable type", span(520, 523));
    expect(DiagnosticCode::K701, "mapping rule", span(340, 360));
    expect(DiagnosticCode::K702, "condition", span(410, 428));

    let ksir = outcome.ksir.as_ref().expect("ksir");
    assert_eq!(
        ksir.relations[0].span,
        span(340, 360),
        "material-symbol relation must carry mapping_span"
    );
    assert_eq!(
        ksir.relations[1].span,
        span(410, 428),
        "symbol-meaning relation must carry condition_span"
    );
    assert_eq!(
        ksir.constraints[1].span,
        span(410, 428),
        "symbol-meaning constraint must carry condition_span"
    );
}
