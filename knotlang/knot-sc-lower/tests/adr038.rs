//! ADR-038 Stage A lowering coverage: `KsirExpr::BitOp` / `BytesBuiltin` to `ScOp`.

use knot_diagnostics::Span;
use knot_ksir::{
    BudgetSpec, HarmonyRelation, HarmonyRelationKind, KSIR_VERSION, KsirBitOp, KsirBytesBuiltin,
    KsirExpr, KsirFunction, KsirHeader, KsirModule, KsirParam, KsirStmt, MappingDefinition,
    RelationId,
};
use knot_material::{MaterialNode, MaterialProperty, MaterialState, Mutability};
use knot_meaning::{
    EvidencePolicy, Goal, Intent, IntentScope, MeaningAuthority, MeaningCondition, MeaningNode,
    Priority,
};
use knot_sc_lower::{ScLoweringContext, lower_stage_a};
use knot_symbol::{RepresentationKind, SymbolNode, SymbolProperty};
use knot_types::{NodeId, PrimitiveType, SemanticTypeId, Type};
use lbm_sc_core::ScOp;

fn span(start: u32, end: u32) -> Span {
    Span {
        start,
        end,
        ..Span::default()
    }
}

fn node(name: &str) -> NodeId {
    NodeId(name.into())
}

fn relation(id: &str, source: &str, target: &str, kind: HarmonyRelationKind) -> HarmonyRelation {
    HarmonyRelation {
        id: RelationId(id.into()),
        source: node(source),
        target: node(target),
        kind,
        mapping: MappingDefinition {
            rule: "explicit mapping".into(),
            declared: true,
        },
        constraints: Vec::new(),
        span: span(0, 0),
    }
}

fn module_with_return(expr: KsirExpr) -> KsirModule {
    KsirModule {
        header: KsirHeader {
            ksir_version: KSIR_VERSION.into(),
            module_id: "adr038.lower".into(),
            source_hash: "22".repeat(32),
            target_abi: 2,
        },
        effects: 0,
        capabilities: Vec::new(),
        budget: BudgetSpec::default(),
        materials: vec![MaterialNode {
            id: node("Counter"),
            type_id: SemanticTypeId("Counter".into()),
            properties: vec![MaterialProperty {
                property_id: "value".into(),
                value_type: Type::u64(),
                mutability: Mutability::Immutable,
            }],
            state: MaterialState::Declared("Ready".into()),
            provenance: None,
            effects: 0,
            span: span(0, 0),
        }],
        symbols: vec![SymbolNode {
            id: node("CountView"),
            type_id: SemanticTypeId("CountView".into()),
            representation: RepresentationKind::Scalar,
            source: Some(node("Counter")),
            properties: vec![SymbolProperty {
                property_id: "value".into(),
                value_type: Type::u64(),
            }],
            span: span(0, 0),
        }],
        meanings: vec![MeaningNode {
            id: node("Compute"),
            type_id: SemanticTypeId("Compute".into()),
            intent: Intent {
                goal: Goal {
                    description: "deterministic meaning".into(),
                },
                scope: IntentScope {
                    target: node("Counter"),
                },
                priority: Priority(1),
            },
            conditions: vec![MeaningCondition {
                description: "state = Ready".into(),
            }],
            authority: MeaningAuthority::Declared,
            evidence_policy: EvidencePolicy {
                allowed_effects: 0,
                require_runtime_check: false,
            },
            span: span(0, 0),
        }],
        relations: vec![
            relation(
                "r_ms",
                "Counter",
                "CountView",
                HarmonyRelationKind::MaterialSymbol,
            ),
            relation(
                "r_sm",
                "CountView",
                "Compute",
                HarmonyRelationKind::SymbolMeaning,
            ),
            relation(
                "r_mm",
                "Counter",
                "Compute",
                HarmonyRelationKind::MaterialMeaning,
            ),
        ],
        constraints: Vec::new(),
        functions: vec![KsirFunction {
            id: knot_ksir::FunctionId(0),
            name: "main".into(),
            params: vec![
                KsirParam {
                    name: "x".into(),
                    ty: Type::u64(),
                },
                KsirParam {
                    name: "b".into(),
                    ty: Type::Primitive(PrimitiveType::Bytes),
                },
            ],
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

fn emitted_ops(expr: KsirExpr) -> Vec<(ScOp, Option<lbm_sc_core::ScSpan>)> {
    let ksir = module_with_return(expr);
    let harmony = knot_harmony::verify(&ksir);
    assert!(harmony.passed, "{:?}", harmony.diagnostics);
    let result = lower_stage_a(&ksir, &harmony, &ScLoweringContext::default())
        .expect("ADR-038 expression must lower and verify");
    result.module.functions[0].blocks[0]
        .instructions
        .iter()
        .map(|instr| (instr.op, instr.span))
        .collect()
}

#[test]
fn bitops_lower_to_exact_sc_ops_with_source_spans() {
    let var_x = || KsirExpr::Var("x".into(), Type::u64(), span(1, 2));
    let cases = [
        (KsirBitOp::And, ScOp::BitAndU64),
        (KsirBitOp::Or, ScOp::BitOrU64),
        (KsirBitOp::Xor, ScOp::BitXorU64),
        (KsirBitOp::Shl, ScOp::ShlU64),
        (KsirBitOp::Shr, ScOp::ShrU64),
    ];
    for (ksir_op, expected_op) in cases {
        let expr = KsirExpr::BitOp {
            op: ksir_op,
            lhs: Box::new(var_x()),
            rhs: Box::new(KsirExpr::Int(3, Type::u64(), span(5, 6))),
            ty: Type::u64(),
            span: span(1, 6),
        };
        let ops = emitted_ops(expr);
        // StoreLocal(1), StoreLocal(0), LoadLocal(x), Const(3), <op>, Return.
        assert_eq!(ops.len(), 6, "{ksir_op:?}: {ops:?}");
        assert_eq!(ops[4].0, expected_op);
        assert_eq!(ops[4].1, Some(lbm_sc_core::ScSpan { start: 1, end: 6 }));
    }
}

#[test]
fn bytes_builtins_lower_to_exact_sc_ops_with_source_spans() {
    let bytes_ty = Type::Primitive(PrimitiveType::Bytes);
    let var_b = || KsirExpr::Var("b".into(), bytes_ty.clone(), span(1, 2));
    let int = |v| KsirExpr::Int(v, Type::u64(), span(3, 4));
    let cases: Vec<(KsirBytesBuiltin, Vec<KsirExpr>, ScOp, Type)> = vec![
        (
            KsirBytesBuiltin::Len,
            vec![var_b()],
            ScOp::BytesLen,
            Type::u64(),
        ),
        (
            KsirBytesBuiltin::Get,
            vec![var_b(), int(0)],
            ScOp::BytesGet,
            Type::u64(),
        ),
        (
            KsirBytesBuiltin::Slice,
            vec![var_b(), int(0), int(2)],
            ScOp::BytesSlice,
            bytes_ty.clone(),
        ),
        (
            KsirBytesBuiltin::Concat,
            vec![var_b(), var_b()],
            ScOp::BytesConcat,
            bytes_ty,
        ),
    ];
    for (ksir_op, args, expected_op, ty) in cases {
        let arg_count = args.len();
        let expr = KsirExpr::BytesBuiltin {
            op: ksir_op,
            args,
            ty,
            span: span(0, 20),
        };
        let ops = emitted_ops(expr);
        // Two entry StoreLocal + one instruction per argument + the builtin + Return.
        assert_eq!(ops.len(), arg_count + 4, "{ksir_op:?}: {ops:?}");
        let op_instr = &ops[ops.len() - 2];
        assert_eq!(op_instr.0, expected_op);
        assert_eq!(op_instr.1, Some(lbm_sc_core::ScSpan { start: 0, end: 20 }));
    }
}

#[test]
fn nested_bitwise_and_bytes_expressions_lower_and_verify() {
    let bytes_ty = Type::Primitive(PrimitiveType::Bytes);
    // (bytes_len(bytes_slice(b, 0, 2)) << bytes_get(b, 1)) ^ 0x0f
    let expr = KsirExpr::BitOp {
        op: KsirBitOp::Xor,
        lhs: Box::new(KsirExpr::BitOp {
            op: KsirBitOp::Shl,
            lhs: Box::new(KsirExpr::BytesBuiltin {
                op: KsirBytesBuiltin::Len,
                args: vec![KsirExpr::BytesBuiltin {
                    op: KsirBytesBuiltin::Slice,
                    args: vec![
                        KsirExpr::Var("b".into(), bytes_ty, span(1, 2)),
                        KsirExpr::Int(0, Type::u64(), span(3, 4)),
                        KsirExpr::Int(2, Type::u64(), span(5, 6)),
                    ],
                    ty: Type::Primitive(PrimitiveType::Bytes),
                    span: span(1, 20),
                }],
                ty: Type::u64(),
                span: span(1, 30),
            }),
            rhs: Box::new(KsirExpr::BytesBuiltin {
                op: KsirBytesBuiltin::Get,
                args: vec![
                    KsirExpr::Var(
                        "b".into(),
                        Type::Primitive(PrimitiveType::Bytes),
                        span(1, 2),
                    ),
                    KsirExpr::Int(1, Type::u64(), span(3, 4)),
                ],
                ty: Type::u64(),
                span: span(1, 18),
            }),
            ty: Type::u64(),
            span: span(1, 40),
        }),
        rhs: Box::new(KsirExpr::Int(15, Type::u64(), span(45, 47))),
        ty: Type::u64(),
        span: span(1, 47),
    };
    let ops = emitted_ops(expr);
    let opcodes: Vec<_> = ops
        .iter()
        .map(|(op, _)| match op {
            ScOp::BytesSlice => "BytesSlice",
            ScOp::BytesLen => "BytesLen",
            ScOp::BytesGet => "BytesGet",
            ScOp::ShlU64 => "ShlU64",
            ScOp::BitXorU64 => "BitXorU64",
            _ => "",
        })
        .filter(|s| !s.is_empty())
        .collect();
    assert_eq!(
        opcodes,
        vec!["BytesSlice", "BytesLen", "BytesGet", "ShlU64", "BitXorU64"]
    );
}
