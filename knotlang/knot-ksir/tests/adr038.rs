//! ADR-038 (Stage A bitwise / bytes primitives) KSIR codec coverage.
//!
//! Append-only discriminants `20` (`BIT_OP`) and `21` (`BYTES_BUILTIN`), with
//! strict fail-closed decoding for unknown codes.

use knot_diagnostics::Span;
use knot_ksir::{
    BudgetSpec, KSIR_VERSION, KsirBitOp, KsirBytesBuiltin, KsirExpr, KsirFunction, KsirHeader,
    KsirModule, KsirParam, KsirStmt, canonical_bytes, from_canonical_bytes, ksir_hash,
};
use knot_source::SourceId;
use knot_types::{PrimitiveType, Type};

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
            module_id: "adr.038.codec".into(),
            source_hash: "11".repeat(32),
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

fn expr_tag_offset(bytes: &[u8]) -> usize {
    bytes
        .windows(b"expr\n".len())
        .position(|window| window == b"expr\n")
        .expect("expr tag")
        + b"expr\n".len()
}

fn adr038_exprs() -> Vec<(u32, u32, KsirExpr)> {
    let u64_ty = Type::u64();
    let bytes_ty = Type::Primitive(PrimitiveType::Bytes);
    let lhs = KsirExpr::Int(0x0f, u64_ty.clone(), span(1, 3));
    let rhs = KsirExpr::Int(3, u64_ty.clone(), span(5, 6));
    let data = KsirExpr::Bytes(vec![1, 2, 3], bytes_ty.clone(), span(1, 8));
    let bit_cases = [
        (0, KsirBitOp::And),
        (1, KsirBitOp::Or),
        (2, KsirBitOp::Xor),
        (3, KsirBitOp::Shl),
        (4, KsirBitOp::Shr),
    ];
    let mut out = Vec::new();
    for (code, op) in bit_cases {
        out.push((
            20,
            code,
            KsirExpr::BitOp {
                op,
                lhs: Box::new(lhs.clone()),
                rhs: Box::new(rhs.clone()),
                ty: u64_ty.clone(),
                span: span(1, 6),
            },
        ));
    }
    let bytes_cases = [
        (0, KsirBytesBuiltin::Len, vec![data.clone()], u64_ty.clone()),
        (
            1,
            KsirBytesBuiltin::Get,
            vec![data.clone(), rhs.clone()],
            u64_ty.clone(),
        ),
        (
            2,
            KsirBytesBuiltin::Slice,
            vec![data.clone(), lhs.clone(), rhs.clone()],
            bytes_ty.clone(),
        ),
        (
            3,
            KsirBytesBuiltin::Concat,
            vec![data.clone(), data],
            bytes_ty,
        ),
    ];
    for (code, op, args, ty) in bytes_cases {
        out.push((
            21,
            code,
            KsirExpr::BytesBuiltin {
                op,
                args,
                ty,
                span: span(0, 14),
            },
        ));
    }
    out
}

#[test]
fn adr038_exprs_round_trip_with_exact_tags_and_codes() {
    for (expected_tag, expected_code, expr) in adr038_exprs() {
        let expected_ty = expr.ty().clone();
        let expected_span = expr.span();
        let module = module_with_expr(expr);
        let bytes = canonical_bytes(&module);
        let start = expr_tag_offset(&bytes);
        let tag = u32::from_le_bytes(bytes[start..start + 4].try_into().expect("4 bytes"));
        let code = u32::from_le_bytes(bytes[start + 4..start + 8].try_into().expect("4 bytes"));
        assert_eq!(tag, expected_tag);
        assert_eq!(code, expected_code);
        let decoded = from_canonical_bytes(&bytes).expect("ADR-038 KSIR must decode");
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
fn adr038_unknown_discriminants_and_operator_codes_fail_closed() {
    for (tag, code, expected_message) in [
        (22u32, 0u32, "unknown expression discriminant 22"),
        (20, 5, "unknown bit op 5"),
        (21, 4, "unknown bytes builtin 4"),
    ] {
        let module = module_with_expr(KsirExpr::Int(1, Type::u64(), span(0, 1)));
        let bytes = canonical_bytes(&module);
        let mut bad = bytes.clone();
        let start = expr_tag_offset(&bytes);
        bad[start..start + 4].copy_from_slice(&tag.to_le_bytes());
        if tag != 22 {
            bad[start + 4..start + 8].copy_from_slice(&code.to_le_bytes());
        }
        let error = from_canonical_bytes(&bad).expect_err("unknown code must be rejected");
        assert!(error.message.contains(expected_message), "{error:?}");
    }
}

#[test]
fn adr038_new_variants_do_not_change_existing_canonical_encoding() {
    // Existing `expr` 0..=19 and `binary_op` 0..=11 encode identically before
    // and after the append-only extension: a frozen 0.1 module hash stays fixed.
    let legacy = KsirExpr::Binary {
        op: knot_ksir::KsirBinaryOp::Add,
        lhs: Box::new(KsirExpr::Int(2, Type::u64(), span(1, 2))),
        rhs: Box::new(KsirExpr::Int(3, Type::u64(), span(3, 4))),
        ty: Type::u64(),
        span: span(1, 4),
    };
    let bytes = canonical_bytes(&module_with_expr(legacy));
    let start = expr_tag_offset(&bytes);
    assert_eq!(
        u32::from_le_bytes(bytes[start..start + 4].try_into().expect("4 bytes")),
        5
    );
    assert_eq!(
        u32::from_le_bytes(bytes[start + 4..start + 8].try_into().expect("4 bytes")),
        0
    );
    assert!(bytes.starts_with(b"KNOT-KSIR-V0.1\n"));
}
