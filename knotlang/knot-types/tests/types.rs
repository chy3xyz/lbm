use knot_types::{
    BinaryOp, EnumType, NodeId, PrimitiveType, SemanticDomain, SemanticRelationKind, SemanticType,
    SemanticTypeId, SemanticTypeRegistry, StructType, Type, builtin_registry, check_binary,
    check_enum_variant, check_struct_fields,
};

fn sem(domain: SemanticDomain, id: &str) -> SemanticType {
    SemanticType {
        domain,
        type_id: SemanticTypeId::new(id),
    }
}

fn id(value: &str) -> SemanticTypeId {
    SemanticTypeId::new(value)
}

#[test]
fn parse_qualified_covers_all_primitives_and_hash256() {
    let cases = [
        ("unit", Type::primitive(PrimitiveType::Unit)),
        ("bool", Type::bool()),
        ("i8", Type::primitive(PrimitiveType::I8)),
        ("i16", Type::primitive(PrimitiveType::I16)),
        ("i32", Type::primitive(PrimitiveType::I32)),
        ("i64", Type::primitive(PrimitiveType::I64)),
        ("u8", Type::primitive(PrimitiveType::U8)),
        ("u16", Type::primitive(PrimitiveType::U16)),
        ("u32", Type::primitive(PrimitiveType::U32)),
        ("u64", Type::u64()),
        ("f32", Type::primitive(PrimitiveType::F32)),
        ("f64", Type::primitive(PrimitiveType::F64)),
        ("string", Type::primitive(PrimitiveType::String)),
        ("bytes", Type::primitive(PrimitiveType::Bytes)),
        ("hash256", Type::Hash256),
    ];
    for (name, expected) in cases {
        assert_eq!(
            Type::parse_qualified(name),
            Some(expected.clone()),
            "{name}"
        );
        assert_eq!(
            Type::parse_qualified(&name.to_uppercase()),
            Some(expected.clone()),
            "{}",
            name.to_uppercase()
        );
    }
    assert_eq!(Type::parse_qualified("Hash256"), Some(Type::Hash256));
    assert_eq!(Type::parse_qualified("U64"), Some(Type::u64()));
    assert_eq!(
        Type::parse_qualified("PrimitiveType::U64"),
        Some(Type::u64())
    );
    assert_eq!(
        Type::parse_qualified("  knot_types::Type::Bool  "),
        Some(Type::bool())
    );
    assert_eq!(Type::parse_qualified("UnknownType"), None);
    assert_eq!(Type::parse_qualified(""), None);
}

#[test]
fn parse_expr_handles_composite_type_syntax() {
    assert_eq!(Type::parse_expr("u64"), Some(Type::u64()));
    assert_eq!(Type::parse_expr("Hash256"), Some(Type::Hash256));
    assert_eq!(Type::parse_expr("()"), Some(Type::unit()));
    assert_eq!(Type::parse_expr("(u64)"), Some(Type::u64()));
    assert_eq!(
        Type::parse_expr("(u64, bool)"),
        Some(Type::Tuple(vec![Type::u64(), Type::bool()]))
    );
    assert_eq!(
        Type::parse_expr("(u64,)"),
        Some(Type::Tuple(vec![Type::u64()]))
    );
    assert_eq!(
        Type::parse_expr("[u64; 4]"),
        Some(Type::Array(Box::new(Type::u64()), 4))
    );
    assert_eq!(
        Type::parse_expr("Option<u64>"),
        Some(Type::Option(Box::new(Type::u64())))
    );
    assert_eq!(
        Type::parse_expr("Result<u64, String>"),
        Some(Type::Result(
            Box::new(Type::u64()),
            Box::new(Type::primitive(PrimitiveType::String))
        ))
    );
    assert_eq!(
        Type::parse_expr("&u64"),
        Some(Type::Reference(Box::new(Type::u64())))
    );
    assert_eq!(
        Type::parse_expr("vec<(u64, Option<bool>)>"),
        Some(Type::Vector(Box::new(Type::Tuple(vec![
            Type::u64(),
            Type::Option(Box::new(Type::bool()))
        ]))))
    );
    assert_eq!(
        Type::parse_expr("&[u64; 2]"),
        Some(Type::Reference(Box::new(Type::Array(
            Box::new(Type::u64()),
            2
        ))))
    );
    assert_eq!(
        Type::parse_expr("cap<FILE_READ:file>"),
        Some(Type::Capability(knot_types::CapabilityType {
            operation: "FILE_READ".into(),
            resource: "file".into(),
        }))
    );
    assert_eq!(
        Type::parse_expr("semantic::material::Resource"),
        Some(Type::semantic(SemanticDomain::Material, "Resource"))
    );
    for invalid in [
        "[u64;]",
        "Option<>",
        "Result<u64>",
        "&",
        "u64 bool",
        "UnknownType",
        "",
    ] {
        assert_eq!(Type::parse_expr(invalid), None, "{invalid}");
    }
}

#[test]
fn check_binary_covers_all_existing_operators() {
    for op in [BinaryOp::Add, BinaryOp::Sub, BinaryOp::Mul, BinaryOp::Div] {
        assert_eq!(
            check_binary(op, &Type::u64(), &Type::u64()),
            Ok(Type::u64())
        );
        assert!(check_binary(op, &Type::u64(), &Type::bool()).is_err());
        assert!(check_binary(op, &Type::bool(), &Type::bool()).is_err());
    }
    for operand in [
        Type::bool(),
        Type::u64(),
        Type::primitive(PrimitiveType::String),
        Type::primitive(PrimitiveType::Bytes),
    ] {
        assert_eq!(
            check_binary(BinaryOp::Eq, &operand, &operand),
            Ok(Type::bool())
        );
    }
    assert!(check_binary(BinaryOp::Eq, &Type::u64(), &Type::bool()).is_err());
    assert!(check_binary(BinaryOp::Eq, &Type::Hash256, &Type::Hash256).is_err());
    assert_eq!(
        check_binary(BinaryOp::Lt, &Type::u64(), &Type::u64()),
        Ok(Type::bool())
    );
    let string_ty = Type::primitive(PrimitiveType::String);
    assert!(check_binary(BinaryOp::Lt, &string_ty, &string_ty).is_err());
}

#[test]
fn check_struct_fields_accepts_valid_and_rejects_invalid() {
    let struct_ty = StructType {
        name: "Record".into(),
        fields: vec![("id".into(), Type::u64()), ("ok".into(), Type::bool())],
    };
    assert!(
        check_struct_fields(
            &struct_ty,
            &[("id".into(), Type::u64()), ("ok".into(), Type::bool())]
        )
        .is_ok()
    );
    assert!(
        check_struct_fields(
            &struct_ty,
            &[("id".into(), Type::bool()), ("ok".into(), Type::bool())]
        )
        .is_err()
    );
    assert!(
        check_struct_fields(
            &struct_ty,
            &[("id".into(), Type::u64()), ("flag".into(), Type::bool())]
        )
        .is_err()
    );
    assert!(check_struct_fields(&struct_ty, &[("id".into(), Type::u64())]).is_err());
}

#[test]
fn check_enum_variant_accepts_valid_and_rejects_invalid() {
    let enum_ty = EnumType {
        name: "Message".into(),
        variants: vec![
            ("Empty".into(), Vec::new()),
            (
                "Data".into(),
                vec![Type::u64(), Type::primitive(PrimitiveType::Bytes)],
            ),
        ],
    };
    assert!(check_enum_variant(&enum_ty, "Empty", &[]).is_ok());
    assert!(
        check_enum_variant(
            &enum_ty,
            "Data",
            &[Type::u64(), Type::primitive(PrimitiveType::Bytes)]
        )
        .is_ok()
    );
    assert!(check_enum_variant(&enum_ty, "Unknown", &[]).is_err());
    assert!(
        check_enum_variant(
            &enum_ty,
            "Data",
            &[Type::bool(), Type::primitive(PrimitiveType::Bytes)]
        )
        .is_err()
    );
    assert!(check_enum_variant(&enum_ty, "Data", &[Type::u64()]).is_err());
}

#[test]
fn semantic_type_registry_registers_and_queries_by_node_and_type_id() {
    let mut registry = SemanticTypeRegistry::new();
    let material = sem(SemanticDomain::Material, "Resource");
    registry.register_type(material.clone()).unwrap();
    registry
        .register_node(NodeId::new("material::file"), material.clone())
        .unwrap();
    assert_eq!(
        registry.node_type(&NodeId::new("material::file")),
        Some(&material)
    );
    assert_eq!(
        registry.get_node(&NodeId::new("material::file")),
        Some(&material)
    );
    assert_eq!(registry.get_type(&id("Resource")), Some(&material));
    assert_eq!(registry.resolve_type(&id("Resource")), Some(&material));
    assert_eq!(
        registry.type_by_domain(SemanticDomain::Material, &id("Resource")),
        Some(&material)
    );
    assert!(registry.contains_type(&material));
    assert_eq!(registry.node_type(&NodeId::new("missing")), None);
    assert_eq!(registry.get_type(&id("Missing")), None);
    assert!(
        registry
            .register_node(NodeId::new("material::file"), material.clone())
            .is_ok()
    );
    assert!(
        registry
            .register_node(
                NodeId::new("material::file"),
                sem(SemanticDomain::Material, "Other")
            )
            .is_err()
    );
    assert!(
        registry
            .register_type(sem(SemanticDomain::Material, ""))
            .is_err()
    );
    registry
        .register_type(sem(SemanticDomain::Symbol, "Resource"))
        .unwrap();
    assert_eq!(registry.get_type(&id("Resource")), None); // ambiguous across domains
}

#[test]
fn semantic_relation_compatibility_checks_domains_and_type_rules() {
    let mut registry = SemanticTypeRegistry::new();
    let material = sem(SemanticDomain::Material, "T");
    let symbol = sem(SemanticDomain::Symbol, "T");
    let meaning = sem(SemanticDomain::Meaning, "T");
    for ty in [material.clone(), symbol.clone(), meaning.clone()] {
        registry.register_type(ty).unwrap();
    }
    assert!(registry.semantic_relation_compatible(
        &id("T"),
        &id("T"),
        SemanticRelationKind::MaterialSymbol
    ));
    assert!(registry.semantic_relation_compatible(
        &id("T"),
        &id("T"),
        SemanticRelationKind::SymbolMeaning
    ));
    assert!(registry.semantic_relation_compatible(
        &id("T"),
        &id("T"),
        SemanticRelationKind::MaterialMeaning
    ));
    assert!(!registry.semantic_relation_compatible(
        &id("T"),
        &id("T"),
        SemanticRelationKind::CrossSource
    )); // same domain would be required
    assert!(!registry.semantic_relation_compatible(
        &id("Unknown"),
        &id("T"),
        SemanticRelationKind::MaterialSymbol
    ));

    let other_symbol = sem(SemanticDomain::Symbol, "OtherSymbol");
    registry.register_type(other_symbol.clone()).unwrap();
    assert!(!registry.semantic_relation_compatible(
        &id("T"),
        &id("OtherSymbol"),
        SemanticRelationKind::MaterialSymbol
    ));
    registry
        .register_relation(
            material.clone(),
            other_symbol.clone(),
            SemanticRelationKind::MaterialSymbol,
        )
        .unwrap();
    assert!(registry.semantic_relation_compatible(
        &id("T"),
        &id("OtherSymbol"),
        SemanticRelationKind::MaterialSymbol
    ));
    assert!(!registry.semantic_relation_compatible(
        &id("OtherSymbol"),
        &id("T"),
        SemanticRelationKind::MaterialSymbol
    )); // wrong domain order

    let derived_meaning = sem(SemanticDomain::Meaning, "Derived");
    registry.register_type(derived_meaning.clone()).unwrap();
    registry
        .register_derivation(derived_meaning, symbol.clone())
        .unwrap();
    assert!(registry.semantic_relation_compatible(
        &id("T"),
        &id("Derived"),
        SemanticRelationKind::SymbolMeaning
    ));
    let cross_material = sem(SemanticDomain::Material, "Cross");
    registry.register_type(cross_material.clone()).unwrap();
    registry
        .register_relation(
            cross_material,
            derived_meaning_from(&registry),
            SemanticRelationKind::CrossSource,
        )
        .unwrap();
    assert!(registry.semantic_relation_compatible(
        &id("Cross"),
        &id("Derived"),
        SemanticRelationKind::CrossSource
    ));
}

fn derived_meaning_from(registry: &SemanticTypeRegistry) -> SemanticType {
    let ty = registry
        .type_by_domain(SemanticDomain::Meaning, &id("Derived"))
        .expect("derived meaning type is registered");
    ty.clone()
}

#[test]
fn builtin_registry_contains_core_types_and_relation_rules() {
    let registry = builtin_registry();
    assert_eq!(
        registry.node_type(&NodeId::new("material::resource")),
        Some(&sem(SemanticDomain::Material, "Resource"))
    );
    assert!(registry.semantic_relation_compatible(
        &id("Resource"),
        &id("Representation"),
        SemanticRelationKind::MaterialSymbol
    ));
    assert!(registry.semantic_relation_compatible(
        &id("Resource"),
        &id("Hash"),
        SemanticRelationKind::MaterialSymbol
    ));
    assert!(registry.semantic_relation_compatible(
        &id("Representation"),
        &id("Intent"),
        SemanticRelationKind::SymbolMeaning
    ));
    assert!(registry.semantic_relation_compatible(
        &id("Resource"),
        &id("Constraint"),
        SemanticRelationKind::MaterialMeaning
    ));
    assert!(!registry.semantic_relation_compatible(
        &id("Resource"),
        &id("Unknown"),
        SemanticRelationKind::MaterialSymbol
    ));
}
