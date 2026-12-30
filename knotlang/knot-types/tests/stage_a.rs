//! Stage A (ADR-034 / ABI 2) executable-type and compatibility coverage.

use knot_types::{
    EnumType, PrimitiveType, STAGE_A_MAX_ARRAY_LEN, STAGE_A_MAX_DEPTH, StructType, Type,
    types_compatible,
};

#[test]
fn stage_a_executable_accepts_scalars_and_structures() {
    let record = Type::Struct(StructType {
        name: "Record".into(),
        fields: vec![
            ("id".into(), Type::u64()),
            ("ok".into(), Type::bool()),
            ("raw".into(), Type::Primitive(PrimitiveType::Bytes)),
            ("digest".into(), Type::Hash256),
            ("unit".into(), Type::unit()),
        ],
    });
    let choice = Type::Enum(EnumType {
        name: "Choice".into(),
        variants: vec![
            ("None".into(), Vec::new()),
            (
                "Data".into(),
                vec![record.clone(), Type::Tuple(vec![Type::u64(), Type::bool()])],
            ),
        ],
    });
    let nested = Type::Array(
        Box::new(Type::Option(Box::new(Type::Result(
            Box::new(choice.clone()),
            Box::new(Type::Array(Box::new(Type::u64()), STAGE_A_MAX_ARRAY_LEN)),
        )))),
        2,
    );
    for ty in [
        Type::unit(),
        Type::bool(),
        Type::u64(),
        Type::Primitive(PrimitiveType::Bytes),
        Type::Hash256,
        record,
        choice,
        nested,
    ] {
        assert!(ty.is_stage_a_executable(), "{}", ty.display());
    }
}

#[test]
fn stage_a_executable_rejects_stage_b_and_metadata_types() {
    for ty in [
        Type::primitive(PrimitiveType::I8),
        Type::primitive(PrimitiveType::I16),
        Type::primitive(PrimitiveType::I32),
        Type::primitive(PrimitiveType::I64),
        Type::primitive(PrimitiveType::U8),
        Type::primitive(PrimitiveType::U16),
        Type::primitive(PrimitiveType::U32),
        Type::primitive(PrimitiveType::F32),
        Type::primitive(PrimitiveType::F64),
        Type::primitive(PrimitiveType::String),
        Type::Vector(Box::new(Type::u64())),
        Type::Reference(Box::new(Type::u64())),
        Type::Function(knot_types::FunctionType {
            params: vec![Type::u64()],
            returns: Box::new(Type::u64()),
        }),
        Type::Capability(knot_types::CapabilityType {
            operation: "FILE_READ".into(),
            resource: "a".into(),
        }),
        Type::semantic(knot_types::SemanticDomain::Material, "Resource"),
        Type::Array(Box::new(Type::primitive(PrimitiveType::String)), 1),
        Type::Tuple(vec![Type::u64(), Type::primitive(PrimitiveType::F64)]),
    ] {
        assert!(!ty.is_stage_a_executable(), "{}", ty.display());
    }
}

#[test]
fn stage_a_executable_enforces_depth_and_array_bounds() {
    let mut ty = Type::u64();
    for _ in 0..STAGE_A_MAX_DEPTH - 1 {
        ty = Type::Option(Box::new(ty));
    }
    assert!(ty.is_stage_a_executable());
    let too_deep = Type::Option(Box::new(ty));
    assert!(!too_deep.is_stage_a_executable());

    assert!(Type::Array(Box::new(Type::u64()), STAGE_A_MAX_ARRAY_LEN).is_stage_a_executable());
    assert!(!Type::Array(Box::new(Type::u64()), STAGE_A_MAX_ARRAY_LEN + 1).is_stage_a_executable());
}

#[test]
fn lbm_executable_semantics_are_unchanged() {
    for ty in [
        Type::unit(),
        Type::bool(),
        Type::u64(),
        Type::Primitive(PrimitiveType::Bytes),
        Type::Hash256,
    ] {
        assert!(ty.is_lbm_executable());
    }
    for ty in [
        Type::Struct(StructType {
            name: "P".into(),
            fields: vec![("x".into(), Type::u64())],
        }),
        Type::Tuple(vec![Type::u64(), Type::u64()]),
        Type::Array(Box::new(Type::u64()), 2),
        Type::Option(Box::new(Type::u64())),
        Type::Result(Box::new(Type::u64()), Box::new(Type::u64())),
        Type::Primitive(PrimitiveType::String),
    ] {
        assert!(!ty.is_lbm_executable(), "{}", ty.display());
    }
}

#[test]
fn types_compatible_compares_structures_and_option_result_sugar() {
    let point = Type::Struct(StructType {
        name: "Point".into(),
        fields: vec![("x".into(), Type::u64()), ("y".into(), Type::u64())],
    });
    let other_point = Type::Struct(StructType {
        name: "Point".into(),
        fields: vec![("x".into(), Type::u64()), ("y".into(), Type::u64())],
    });
    let renamed = Type::Struct(StructType {
        name: "Other".into(),
        fields: vec![("x".into(), Type::u64()), ("y".into(), Type::u64())],
    });
    assert!(types_compatible(&point, &other_point));
    assert!(!types_compatible(&point, &renamed));
    assert!(types_compatible(
        &Type::Tuple(vec![Type::u64(), Type::bool()]),
        &Type::Tuple(vec![Type::u64(), Type::bool()])
    ));
    assert!(!types_compatible(
        &Type::Array(Box::new(Type::u64()), 2),
        &Type::Array(Box::new(Type::u64()), 3)
    ));
    assert!(!types_compatible(&Type::u64(), &Type::bool()));

    let option_enum = Type::Enum(EnumType {
        name: "Option".into(),
        variants: vec![
            ("None".into(), Vec::new()),
            ("Some".into(), vec![Type::u64()]),
        ],
    });
    assert_eq!(
        Type::parse_expr(&Type::Option(Box::new(Type::u64())).display()),
        Some(Type::Option(Box::new(Type::u64())))
    );
    assert!(types_compatible(
        &Type::Option(Box::new(Type::u64())),
        &option_enum
    ));
    assert!(types_compatible(
        &option_enum,
        &Type::Option(Box::new(Type::u64()))
    ));
    assert!(!types_compatible(
        &option_enum,
        &Type::Option(Box::new(Type::bool()))
    ));

    let result_enum = Type::Enum(EnumType {
        name: "Result".into(),
        variants: vec![
            ("Ok".into(), vec![Type::u64()]),
            ("Err".into(), vec![Type::Primitive(PrimitiveType::Bytes)]),
        ],
    });
    assert!(types_compatible(
        &Type::Result(
            Box::new(Type::u64()),
            Box::new(Type::Primitive(PrimitiveType::Bytes))
        ),
        &result_enum
    ));
}

#[test]
fn parse_expr_depth_guard_fails_closed() {
    let deep = format!("{}u64{}", "&".repeat(200), "");
    assert_eq!(Type::parse_expr(&deep), None);
    assert_eq!(
        Type::parse_expr("Option<u64>"),
        Some(Type::Option(Box::new(Type::u64())))
    );
}
