//! Stage A (ADR-034 / ABI 2) KSIR codec coverage: append-only discriminants 10..19.

use knot_diagnostics::Span;
use knot_ksir::{
    BudgetSpec, KSIR_STAGE_A_VERSION, KSIR_VERSION, KsirExpr, KsirFunction, KsirHeader, KsirModule,
    KsirParam, KsirStmt, canonical_bytes, from_canonical_bytes, ksir_hash,
};
use knot_source::SourceId;
use knot_types::{EnumType, StructType, Type};

fn span(start: u32, end: u32) -> Span {
    Span {
        source_id: SourceId(1),
        start,
        end,
    }
}

fn module_with_expr(expr: KsirExpr) -> KsirModule {
    KsirModule {
        header: KsirHeader {
            ksir_version: KSIR_VERSION.into(),
            module_id: "stage.a.codec".into(),
            source_hash: "00".repeat(32),
            target_abi: 2,
        },
        effects: 0,
        capabilities: Vec::new(),
        budget: BudgetSpec::default(),
        materials: Vec::new(),
        symbols: Vec::new(),
        meanings: Vec::new(),
        relations: Vec::new(),
        constraints: Vec::new(),
        functions: vec![KsirFunction {
            id: knot_ksir::FunctionId(0),
            name: "main".into(),
            params: vec![KsirParam {
                name: "arg".into(),
                ty: Type::u64(),
            }],
            returns: vec![expr.ty().clone()],
            effects: 0,
            body: vec![KsirStmt::Return {
                value: Some(expr),
                span: span(10, 20),
            }],
            span: span(0, 20),
        }],
    }
}

fn stage_a_exprs() -> Vec<(u32, KsirExpr)> {
    let u64_ty = Type::u64();
    let bool_ty = Type::bool();
    let record = Type::Struct(StructType {
        name: "Record".into(),
        fields: vec![("a".into(), u64_ty.clone()), ("b".into(), bool_ty.clone())],
    });
    let choice = Type::Enum(EnumType {
        name: "Choice".into(),
        variants: vec![
            ("None".into(), Vec::new()),
            ("Some".into(), vec![u64_ty.clone()]),
        ],
    });
    let tuple = Type::Tuple(vec![u64_ty.clone(), bool_ty.clone()]);
    let array = Type::Array(Box::new(u64_ty.clone()), 2);
    let int = KsirExpr::Int(7, u64_ty.clone(), span(1, 2));
    let var = KsirExpr::Var("arg".into(), u64_ty.clone(), span(3, 6));
    vec![
        (
            10,
            KsirExpr::StructPack(
                "Record".into(),
                vec![
                    ("a".into(), int.clone()),
                    (
                        "b".into(),
                        KsirExpr::Bool(true, bool_ty.clone(), span(7, 11)),
                    ),
                ],
                record.clone(),
                span(0, 12),
            ),
        ),
        (
            11,
            KsirExpr::StructGet(
                Box::new(KsirExpr::Var("r".into(), record, span(1, 2))),
                "a".into(),
                u64_ty.clone(),
                span(1, 4),
            ),
        ),
        (
            12,
            KsirExpr::EnumMake(
                "Choice".into(),
                "Some".into(),
                Some(Box::new(int.clone())),
                choice.clone(),
                span(0, 18),
            ),
        ),
        (
            13,
            KsirExpr::EnumCase(
                Box::new(KsirExpr::Var("c".into(), choice.clone(), span(1, 2))),
                u64_ty.clone(),
                span(0, 12),
            ),
        ),
        (
            14,
            KsirExpr::EnumPayload(
                Box::new(KsirExpr::Var("c".into(), choice, span(1, 2))),
                "Choice".into(),
                "Some".into(),
                u64_ty.clone(),
                span(0, 27),
            ),
        ),
        (
            15,
            KsirExpr::TuplePack(
                vec![
                    int.clone(),
                    KsirExpr::Bool(false, bool_ty.clone(), span(3, 8)),
                ],
                tuple.clone(),
                span(0, 9),
            ),
        ),
        (
            16,
            KsirExpr::TupleGet(
                Box::new(KsirExpr::Var("t".into(), tuple, span(1, 2))),
                1,
                bool_ty,
                span(1, 4),
            ),
        ),
        (
            17,
            KsirExpr::ArrayNew(vec![int.clone(), var.clone()], array.clone(), span(0, 11)),
        ),
        (
            18,
            KsirExpr::ArrayGet(
                Box::new(KsirExpr::Var("a".into(), array.clone(), span(1, 2))),
                Box::new(var.clone()),
                u64_ty.clone(),
                span(1, 6),
            ),
        ),
        (
            19,
            KsirExpr::ArraySet(
                Box::new(KsirExpr::Var("a".into(), array.clone(), span(1, 2))),
                Box::new(var),
                Box::new(int),
                array,
                span(1, 17),
            ),
        ),
    ]
}

#[test]
fn stage_a_version_constant_is_two_and_0_1_domain_is_frozen() {
    assert_eq!(KSIR_STAGE_A_VERSION, 2);
    assert_eq!(KSIR_VERSION, "0.1");
    assert!(
        canonical_bytes(&module_with_expr(KsirExpr::Int(1, Type::u64(), span(0, 1))))
            .starts_with(b"KNOT-KSIR-V0.1\n")
    );
}

#[test]
fn all_stage_a_expr_variants_round_trip_exactly() {
    for (expected_tag, expr) in stage_a_exprs() {
        let expected_ty = expr.ty().clone();
        let expected_span = expr.span();
        let module = module_with_expr(expr);
        let bytes = canonical_bytes(&module);
        let expr_tag_offset = bytes
            .windows(b"expr\n".len())
            .position(|window| window == b"expr\n")
            .expect("expr tag");
        let tag = u32::from_le_bytes(
            bytes[expr_tag_offset + b"expr\n".len()..expr_tag_offset + b"expr\n".len() + 4]
                .try_into()
                .expect("4 bytes"),
        );
        assert_eq!(tag, expected_tag, "discriminant mismatch");
        let decoded = from_canonical_bytes(&bytes).expect("stage A KSIR must decode");
        assert_eq!(decoded, module);
        assert_eq!(canonical_bytes(&decoded), bytes);
        assert_eq!(ksir_hash(&decoded), ksir_hash(&module));
        let decoded_expr = match &decoded.functions[0].body[0] {
            KsirStmt::Return { value: Some(e), .. } => e,
            other => panic!("unexpected statement {other:?}"),
        };
        assert_eq!(decoded_expr.ty(), &expected_ty);
        assert_eq!(decoded_expr.span(), expected_span);
    }
}

#[test]
fn unknown_expr_discriminant_22_is_rejected_fail_closed() {
    let module = module_with_expr(KsirExpr::Int(1, Type::u64(), span(0, 1)));
    let bytes = canonical_bytes(&module);
    let expr_tag_offset = bytes
        .windows(b"expr\n".len())
        .position(|window| window == b"expr\n")
        .expect("expr tag");
    let mut bad = bytes.clone();
    let start = expr_tag_offset + b"expr\n".len();
    bad[start..start + 4].copy_from_slice(&22u32.to_le_bytes());
    let error = from_canonical_bytes(&bad).expect_err("unknown discriminant must be rejected");
    assert!(error.message.contains("unknown expression discriminant 22"));
}

#[test]
fn truncated_stage_a_canonical_bytes_are_rejected() {
    let module = module_with_expr(stage_a_exprs()[0].1.clone());
    let bytes = canonical_bytes(&module);
    for len in 0..bytes.len() {
        assert!(
            from_canonical_bytes(&bytes[..len]).is_err(),
            "prefix of length {len} must be rejected"
        );
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(from_canonical_bytes(&trailing).is_err());
}

#[test]
fn stage_a_expr_boolean_option_discriminant_is_strict() {
    let module = module_with_expr(stage_a_exprs()[2].1.clone());
    let bytes = canonical_bytes(&module);
    let mut marker = Vec::new();
    marker.extend_from_slice(b"expr\n");
    marker.extend_from_slice(&12u32.to_le_bytes());
    marker.extend_from_slice(&6u64.to_le_bytes());
    marker.extend_from_slice(b"Choice");
    marker.extend_from_slice(&4u64.to_le_bytes());
    marker.extend_from_slice(b"Some");
    let enum_make_offset = bytes
        .windows(marker.len())
        .position(|window| window == marker)
        .expect("EnumMake payload prefix");
    let bool_offset = enum_make_offset + marker.len();
    let mut bad = bytes.clone();
    bad[bool_offset..bool_offset + 4].copy_from_slice(&2u32.to_le_bytes());
    let error = from_canonical_bytes(&bad).expect_err("invalid boolean must be rejected");
    assert!(error.message.contains("invalid boolean discriminant 2"));
}
