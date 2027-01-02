//! Stage A (ADR-034 / ABI 2) boundary helpers for the frozen 0.1 lowering path.
//!
//! The 0.1 BSIR lowering path never downgrades structured values into byte
//! strings or silently drops them. Every Stage A expression that reaches the
//! 0.1 path is refused with `K301`, naming ADR-034 and `--target lbm02-sc`.

use knot_diagnostics::{Diagnostic, DiagnosticCode, Span};

/// Numeric ABI version of the LBM 0.2 Semantic Contract format.
pub const SC_ABI_VERSION: u16 = 2;

/// ABI 1 rejection message for Stage A expressions (ADR-034).
pub const STAGE_A_REJECTION: &str = "Stage A structured values require ADR-034 / LBM 0.2 Semantic Contract (ABI 2); \
     recompile with --target lbm02-sc (LBM 0.1 refuses structured values rather than degrading them)";

/// ABI 1 rejection message for ADR-038 bitwise / bytes primitives.
pub const ADR_038_REJECTION: &str = "ADR-038 Stage A bitwise and bytes primitives require \
     LBM 0.2 Semantic Contract (ABI 2); recompile with --target lbm02-sc";

/// Construct the `K301` diagnostic emitted when a Stage A expression reaches
/// the ABI 1 lowering path.
pub fn reject_stage_a(feature: &str, span: Option<Span>) -> Diagnostic {
    Diagnostic::error(
        DiagnosticCode::K301,
        format!("{feature}: {STAGE_A_REJECTION}"),
        span,
    )
    .with_help("recompile with --target lbm02-sc to emit an LBM02SC (ABI 2) binary")
}

/// True when `expr` is one of the ten Stage A `KsirExpr` variants.
pub fn is_stage_a_expr(expr: &knot_ksir::KsirExpr) -> bool {
    use knot_ksir::KsirExpr;
    matches!(
        expr,
        KsirExpr::StructPack(_, _, _, _)
            | KsirExpr::StructGet(_, _, _, _)
            | KsirExpr::EnumMake(_, _, _, _, _)
            | KsirExpr::EnumCase(_, _, _)
            | KsirExpr::EnumPayload(_, _, _, _, _)
            | KsirExpr::TuplePack(_, _, _)
            | KsirExpr::TupleGet(_, _, _, _)
            | KsirExpr::ArrayNew(_, _, _)
            | KsirExpr::ArrayGet(_, _, _, _)
            | KsirExpr::ArraySet(_, _, _, _, _)
            | KsirExpr::BitOp { .. }
            | KsirExpr::BytesBuiltin { .. }
    )
}

/// True when `expr` is an ADR-038 Stage A bitwise or bytes expression.
pub fn is_adr038_expr(expr: &knot_ksir::KsirExpr) -> bool {
    matches!(
        expr,
        knot_ksir::KsirExpr::BitOp { .. } | knot_ksir::KsirExpr::BytesBuiltin { .. }
    )
}
