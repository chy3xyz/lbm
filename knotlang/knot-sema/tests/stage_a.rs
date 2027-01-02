//! Stage A (ADR-034 / ABI 2) semantic analysis and KSIR construction coverage.

use knot_ast::{
    BinOp, Expr, FunctionDecl, Item, MaterialDecl, Module, ModuleHeader, ParamDecl, PropertyDecl,
    Stmt, StructuredType, TypeDecl, TypeExpr, TypeExpression, TypeFieldDecl, TypeVariantDecl, Word,
};
use knot_diagnostics::{DiagnosticCode, Span};
use knot_ksir::{KsirExpr, KsirStmt};
use knot_sema::{SemaConfig, SemaOutcome, analyze};
use knot_types::Type;

fn span(start: u32, end: u32) -> Span {
    Span {
        start,
        end,
        ..Span::default()
    }
}

fn word(text: &str) -> Word {
    Word {
        text: text.into(),
        span: span(0, 0),
    }
}

fn legacy_type(name: &str) -> TypeExpr {
    TypeExpr {
        name: name.into(),
        structured: None,
        span: span(0, 0),
    }
}

fn base(name: &str) -> TypeExpression {
    TypeExpression {
        kind: StructuredType::Base(name.into()),
        span: span(0, 0),
    }
}

fn config(target_abi: u16) -> SemaConfig {
    SemaConfig {
        source_hash: "00".repeat(32),
        target_abi,
    }
}

fn empty_module() -> Module {
    Module {
        header: ModuleHeader {
            name: "stage.a.sema".into(),
            name_span: span(8, 21),
            effects: vec![word("PURE")],
            capabilities: Vec::new(),
            budget: None,
            span: span(0, 21),
        },
        items: Vec::new(),
        span: span(0, 21),
        imports: Vec::new(),
        type_decls: Vec::new(),
    }
}

fn function(name: &str, params: Vec<ParamDecl>, ret: Option<&str>, body: Vec<Stmt>) -> Item {
    let explicit = ret.is_some();
    Item::Function(FunctionDecl {
        name: word(name),
        type_params: Vec::new(),
        params,
        returns: legacy_type(ret.unwrap_or("unit")),
        body,
        span: span(0, 100),
        return_type_span: span(0, 4),
        return_type_explicit: explicit,
        type_expr: ret.map(|_| base(ret.unwrap())),
    })
}

fn ret(expr: Expr) -> Stmt {
    Stmt::Return {
        value: Some(expr),
        span: span(0, 20),
    }
}

fn let_stmt(name: &str, ty: Option<&str>, value: Expr) -> Stmt {
    Stmt::Let {
        name: word(name),
        ty: ty.map(legacy_type),
        value,
        span: span(0, 30),
    }
}

fn int(value: u64) -> Expr {
    Expr::Int(value, span(0, 1))
}

fn var(name: &str) -> Expr {
    Expr::Var(name.into(), span(0, 1))
}

fn point_decl() -> TypeDecl {
    TypeDecl {
        name: word("Point"),
        fields: vec![
            TypeFieldDecl {
                name: word("x"),
                ty: base("u64"),
                span: span(0, 5),
            },
            TypeFieldDecl {
                name: word("y"),
                ty: base("bool"),
                span: span(0, 5),
            },
        ],
        variants: Vec::new(),
        span: span(0, 20),
    }
}

fn choice_decl() -> TypeDecl {
    TypeDecl {
        name: word("Choice"),
        fields: Vec::new(),
        variants: vec![
            TypeVariantDecl {
                name: word("A"),
                payload: Some(base("u64")),
                span: span(0, 8),
            },
            TypeVariantDecl {
                name: word("B"),
                payload: None,
                span: span(0, 3),
            },
        ],
        span: span(0, 20),
    }
}

fn k301(outcome: &SemaOutcome) -> Vec<&knot_diagnostics::Diagnostic> {
    outcome
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::K301)
        .collect()
}

#[test]
fn abi1_struct_pack_rejected_with_adr034_hint() {
    let mut module = empty_module();
    module.type_decls.push(point_decl());
    module.items.push(function(
        "main",
        Vec::new(),
        Some("u64"),
        vec![ret(Expr::StructPack(
            "Point".into(),
            vec![
                ("x".into(), int(1)),
                ("y".into(), Expr::Bool(true, span(0, 4))),
            ],
            span(0, 20),
        ))],
    ));
    let outcome = analyze(&module, &config(1));
    let errors = k301(&outcome);
    assert_eq!(errors.len(), 1, "{:?}", errors);
    assert!(errors[0].message.contains("ADR-034"), "{:?}", errors[0]);
    assert!(
        errors[0].message.contains("--target lbm02-sc"),
        "{:?}",
        errors[0]
    );
}

#[test]
fn abi1_rejects_every_stage_a_expression_with_adr034_hint() {
    let stage_a_exprs = vec![
        Expr::StructPack("Point".into(), vec![("x".into(), int(1))], span(0, 10)),
        Expr::StructGet(Box::new(var("p")), "x".into(), span(0, 10)),
        Expr::EnumMake(
            "Choice".into(),
            "A".into(),
            Some(Box::new(int(1))),
            span(0, 10),
        ),
        Expr::EnumCase(Box::new(var("c")), span(0, 10)),
        Expr::EnumPayload(Box::new(var("c")), "Choice".into(), "A".into(), span(0, 10)),
        Expr::TuplePack(vec![int(1), int(2)], span(0, 10)),
        Expr::TupleGet(Box::new(var("t")), 0, span(0, 10)),
        Expr::ArrayNew(vec![int(1), int(2)], span(0, 10)),
        Expr::ArrayGet(Box::new(var("a")), Box::new(int(0)), span(0, 10)),
        Expr::ArraySet(
            Box::new(var("a")),
            Box::new(int(0)),
            Box::new(int(9)),
            span(0, 10),
        ),
    ];
    for expr in stage_a_exprs {
        let mut module = empty_module();
        module.items.push(function(
            "main",
            Vec::new(),
            Some("u64"),
            vec![ret(expr.clone())],
        ));
        let outcome = analyze(&module, &config(1));
        let errors = k301(&outcome);
        assert!(
            errors.iter().any(|d| {
                d.message.contains("ADR-034") && d.message.contains("--target lbm02-sc")
            }),
            "{expr:?} -> {:?}",
            outcome.diagnostics
        );
    }
}

#[test]
fn abi2_struct_pack_and_get_emit_typed_ksir() {
    let mut module = empty_module();
    module.type_decls.push(point_decl());
    module.items.push(function(
        "main",
        Vec::new(),
        Some("u64"),
        vec![
            let_stmt(
                "p",
                Some("Point"),
                Expr::StructPack(
                    "Point".into(),
                    vec![
                        ("y".into(), Expr::Bool(true, span(0, 4))),
                        ("x".into(), int(7)),
                    ],
                    span(0, 20),
                ),
            ),
            ret(Expr::StructGet(Box::new(var("p")), "x".into(), span(0, 6))),
        ],
    ));
    let outcome = analyze(&module, &config(2));
    assert!(k301(&outcome).is_empty(), "{:?}", outcome.diagnostics);
    let ksir = outcome.ksir.expect("ksir");
    assert_eq!(ksir.header.target_abi, 2);
    let KsirStmt::Let { value, ty, .. } = &ksir.functions[0].body[0] else {
        panic!("expected let");
    };
    assert_eq!(ty.display(), "Point");
    let KsirExpr::StructPack(name, fields, pack_ty, _) = value else {
        panic!("expected StructPack, got {value:?}");
    };
    assert_eq!(name, "Point");
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].0, "x");
    assert_eq!(fields[1].0, "y");
    assert_eq!(pack_ty.display(), "Point");
    assert!(matches!(
        &ksir.functions[0].body[1],
        KsirStmt::Return {
            value: Some(KsirExpr::StructGet(_, field, field_ty, _)),
            ..
        } if field == "x" && *field_ty == Type::u64()
    ));
}

#[test]
fn abi2_struct_pack_rejects_unknown_duplicate_and_missing_fields() {
    let cases: Vec<Vec<(String, Expr)>> = vec![
        vec![("x".into(), int(1)), ("z".into(), int(2))],
        vec![
            ("x".into(), int(1)),
            ("x".into(), int(2)),
            ("y".into(), Expr::Bool(true, span(0, 4))),
        ],
        vec![("x".into(), int(1))],
        vec![
            ("x".into(), Expr::Bool(true, span(0, 4))),
            ("y".into(), Expr::Bool(true, span(0, 4))),
        ],
    ];
    for fields in cases {
        let mut module = empty_module();
        module.type_decls.push(point_decl());
        module.items.push(function(
            "main",
            Vec::new(),
            Some("u64"),
            vec![ret(Expr::StructPack("Point".into(), fields, span(0, 20)))],
        ));
        let outcome = analyze(&module, &config(2));
        assert!(!k301(&outcome).is_empty(), "fields must be rejected");
    }
}

#[test]
fn abi2_enum_make_case_and_payload_emit_ksir() {
    let mut module = empty_module();
    module.type_decls.push(choice_decl());
    module.items.push(function(
        "main",
        Vec::new(),
        Some("u64"),
        vec![
            let_stmt(
                "c",
                Some("Choice"),
                Expr::EnumMake(
                    "Choice".into(),
                    "A".into(),
                    Some(Box::new(int(9))),
                    span(0, 14),
                ),
            ),
            ret(Expr::Binary {
                op: BinOp::Add,
                lhs: Box::new(Expr::EnumCase(Box::new(var("c")), span(0, 10))),
                rhs: Box::new(Expr::EnumPayload(
                    Box::new(var("c")),
                    "Choice".into(),
                    "A".into(),
                    span(0, 20),
                )),
                span: span(0, 30),
            }),
        ],
    ));
    let outcome = analyze(&module, &config(2));
    assert!(k301(&outcome).is_empty(), "{:?}", outcome.diagnostics);
    let body = &outcome.ksir.expect("ksir").functions[0].body;
    assert!(
        matches!(body[0], KsirStmt::Let { value: KsirExpr::EnumMake(ref name, ref variant, Some(_), _, _), .. } if name == "Choice" && variant == "A")
    );
    let KsirStmt::Return {
        value: Some(KsirExpr::Binary { lhs, rhs, .. }),
        ..
    } = &body[1]
    else {
        panic!("expected binary return");
    };
    assert!(matches!(lhs.as_ref(), KsirExpr::EnumCase(_, ty, _) if *ty == Type::u64()));
    assert!(
        matches!(rhs.as_ref(), KsirExpr::EnumPayload(_, name, variant, ty, _) if name == "Choice" && variant == "A" && *ty == Type::u64())
    );
}

#[test]
fn abi2_option_result_sugar_round_trips_and_typechecks() {
    let sugar = [
        Expr::EnumMake("Option".into(), "None".into(), None, span(0, 12)),
        Expr::EnumMake(
            "Option".into(),
            "Some".into(),
            Some(Box::new(int(5))),
            span(0, 15),
        ),
        Expr::EnumMake(
            "Result".into(),
            "Ok".into(),
            Some(Box::new(int(5))),
            span(0, 14),
        ),
        Expr::EnumMake(
            "Result".into(),
            "Err".into(),
            Some(Box::new(Expr::Bytes(b"e".to_vec(), span(0, 3)))),
            span(0, 16),
        ),
    ];
    let mut body = Vec::new();
    for (index, expr) in sugar.iter().enumerate() {
        body.push(let_stmt(&format!("v{index}"), None, expr.clone()));
    }
    body.push(ret(Expr::EnumPayload(
        Box::new(var("v1")),
        "Option".into(),
        "Some".into(),
        span(0, 20),
    )));
    let mut module = empty_module();
    module
        .items
        .push(function("main", Vec::new(), Some("u64"), body));
    let outcome = analyze(&module, &config(2));
    assert!(k301(&outcome).is_empty(), "{:?}", outcome.diagnostics);
    let ksir = outcome.ksir.expect("ksir");
    for (index, _) in sugar.iter().enumerate() {
        let KsirStmt::Let { ty, .. } = &ksir.functions[0].body[index] else {
            panic!("expected let");
        };
        assert!(ty.is_stage_a_executable(), "{}", ty.display());
        assert_eq!(Type::parse_expr(&ty.display()), Some(ty.clone()));
    }
    let KsirStmt::Let { ty, .. } = &ksir.functions[0].body[1] else {
        panic!("expected let");
    };
    assert_eq!(ty.display(), "option<u64>");
    assert!(matches!(
        &ksir.functions[0].body[4],
        KsirStmt::Return {
            value: Some(KsirExpr::EnumPayload(_, name, variant, ty, _)),
            ..
        } if name == "Option" && variant == "Some" && *ty == Type::u64()
    ));
}

#[test]
fn abi2_tuple_pack_and_get_emit_ksir() {
    let mut module = empty_module();
    module.items.push(function(
        "main",
        Vec::new(),
        Some("u64"),
        vec![ret(Expr::TupleGet(
            Box::new(Expr::TuplePack(
                vec![int(1), Expr::Bool(true, span(0, 4))],
                span(0, 10),
            )),
            0,
            span(0, 12),
        ))],
    ));
    let outcome = analyze(&module, &config(2));
    assert!(k301(&outcome).is_empty(), "{:?}", outcome.diagnostics);
    let KsirStmt::Return {
        value: Some(KsirExpr::TupleGet(inner, index, ty, _)),
        ..
    } = &outcome.ksir.expect("ksir").functions[0].body[0]
    else {
        panic!("expected TupleGet");
    };
    assert_eq!(*index, 0);
    assert_eq!(*ty, Type::u64());
    assert!(matches!(inner.as_ref(), KsirExpr::TuplePack(items, _, _) if items.len() == 2));
}

#[test]
fn abi2_array_new_get_and_set_emit_ksir() {
    let arr = Expr::ArrayNew(vec![int(1), int(2), int(3)], span(0, 12));
    let updated = Expr::ArraySet(
        Box::new(var("a")),
        Box::new(int(1)),
        Box::new(int(9)),
        span(0, 22),
    );
    let mut module = empty_module();
    module.items.push(function(
        "main",
        Vec::new(),
        Some("u64"),
        vec![
            let_stmt("a", Some("[u64; 3]"), arr),
            let_stmt("b", Some("[u64; 3]"), updated),
            ret(Expr::ArrayGet(
                Box::new(var("b")),
                Box::new(int(1)),
                span(0, 12),
            )),
        ],
    ));
    let outcome = analyze(&module, &config(2));
    assert!(k301(&outcome).is_empty(), "{:?}", outcome.diagnostics);
    let body = &outcome.ksir.expect("ksir").functions[0].body;
    assert!(
        matches!(body[0], KsirStmt::Let { value: KsirExpr::ArrayNew(ref items, ref ty, _), .. } if items.len() == 3 && *ty == Type::Array(Box::new(Type::u64()), 3))
    );
    assert!(
        matches!(body[1], KsirStmt::Let { value: KsirExpr::ArraySet(_, _, _, ref ty, _), .. } if *ty == Type::Array(Box::new(Type::u64()), 3))
    );
    assert!(
        matches!(body[2], KsirStmt::Return { value: Some(KsirExpr::ArrayGet(_, _, ref ty, _)), .. } if *ty == Type::u64())
    );
}

#[test]
fn abi2_structured_signatures_and_properties_are_checked() {
    let mut module = empty_module();
    module.type_decls.push(point_decl());
    module.items.push(Item::Material(MaterialDecl {
        name: word("Store"),
        properties: vec![PropertyDecl {
            name: word("pts"),
            ty: legacy_type("[Point; 2]"),
            mutable: false,
            span: span(0, 12),
            type_expr: Some(TypeExpression {
                kind: StructuredType::Array(Box::new(StructuredType::Base("Point".into())), 2),
                span: span(0, 12),
            }),
        }],
        state: None,
        effects: Vec::new(),
        span: span(0, 30),
        provenance: None,
        type_expr: None,
    }));
    module.items.push(function(
        "echo",
        vec![ParamDecl {
            name: word("p"),
            ty: legacy_type("Point"),
            span: span(0, 8),
            type_expr: Some(base("Point")),
        }],
        Some("Point"),
        vec![ret(var("p"))],
    ));
    let outcome = analyze(&module, &config(2));
    assert!(k301(&outcome).is_empty(), "{:?}", outcome.diagnostics);
    let ksir = outcome.ksir.expect("ksir");
    assert_eq!(ksir.functions[0].params[0].ty.display(), "Point");
    assert_eq!(ksir.functions[0].returns[0].display(), "Point");
    assert_eq!(
        ksir.materials[0].properties[0].value_type.display(),
        "[Point; 2]"
    );
}

#[test]
fn abi2_rejects_stage_b_types_inside_structures() {
    let mut module = empty_module();
    module.type_decls.push(TypeDecl {
        name: word("Bad"),
        fields: vec![TypeFieldDecl {
            name: word("score"),
            ty: base("f64"),
            span: span(0, 8),
        }],
        variants: Vec::new(),
        span: span(0, 20),
    });
    module.items.push(function(
        "main",
        Vec::new(),
        Some("Bad"),
        vec![ret(Expr::StructPack(
            "Bad".into(),
            vec![("score".into(), int(1))],
            span(0, 20),
        ))],
    ));
    let outcome = analyze(&module, &config(2));
    assert!(!k301(&outcome).is_empty());
    assert!(
        outcome
            .diagnostics
            .iter()
            .any(|d| d.message.contains("f64"))
    );
}

#[test]
fn abi2_rejects_structured_type_mismatches() {
    let mut module = empty_module();
    module.type_decls.push(point_decl());
    module.type_decls.push(choice_decl());
    module.items.push(function(
        "main",
        Vec::new(),
        Some("u64"),
        vec![
            let_stmt(
                "c",
                Some("Choice"),
                Expr::EnumMake(
                    "Choice".into(),
                    "A".into(),
                    Some(Box::new(Expr::Bool(true, span(0, 4)))),
                    span(0, 14),
                ),
            ),
            let_stmt(
                "bad_tuple",
                Some("(u64, bool)"),
                Expr::TupleGet(
                    Box::new(Expr::TuplePack(vec![int(1), int(2)], span(0, 10))),
                    5,
                    span(0, 12),
                ),
            ),
            let_stmt(
                "bad_array",
                Some("[u64; 2]"),
                Expr::ArrayNew(vec![int(1), Expr::Bool(true, span(0, 4))], span(0, 12)),
            ),
            ret(int(0)),
        ],
    ));
    let outcome = analyze(&module, &config(2));
    let errors = k301(&outcome);
    assert!(errors.len() >= 3, "{:?}", errors);
}

#[test]
fn abi2_deep_expression_respects_depth_limit() {
    let mut expr = int(1);
    for _ in 0..96 {
        expr = Expr::TuplePack(vec![expr, int(2)], span(0, 10));
    }
    let mut module = empty_module();
    module
        .items
        .push(function("main", Vec::new(), Some("u64"), vec![ret(expr)]));
    let outcome = analyze(&module, &config(2));
    assert!(
        k301(&outcome)
            .iter()
            .any(|d| d.message.contains("maximum expression recursion depth")),
        "{:?}",
        outcome.diagnostics
    );
}
