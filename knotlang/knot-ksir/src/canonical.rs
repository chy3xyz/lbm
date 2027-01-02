//! Deterministic canonicalization and hashing of KSIR modules (§15 Phase 3).

use sha2::{Digest, Sha256};

use crate::{
    BudgetSpec, CapabilitySpec, ConstraintId, HarmonyConstraint, HarmonyRelation, KsirBinaryOp,
    KsirBitOp, KsirBytesBuiltin, KsirExpr, KsirFunction, KsirHeader, KsirModule, KsirParam,
    KsirStmt, KsirUnaryOp, RelationId,
};
use knot_material::{MaterialNode, MaterialState, Mutability, Provenance};
use knot_meaning::MeaningNode;
use knot_symbol::{RepresentationKind, SymbolNode};
use knot_types::{NodeId, PrimitiveType, SemanticDomain, SemanticType, SemanticTypeId, Type};

/// Shared canonical codec constants (§14.2, §15 Phase 3).
///
/// The encoder and the fail-closed decoder both read from this table so that
/// tags, discriminants and domain labels cannot drift apart.
pub(super) mod table {
    /// Section tags (written as `<tag>\n`).
    pub mod tag {
        pub const HEADER: &str = "header";
        pub const BUDGET: &str = "budget";
        pub const CAPABILITY: &str = "capability";
        pub const TYPE: &str = "type";
        pub const MATERIAL: &str = "material";
        pub const SYMBOL: &str = "symbol";
        pub const MEANING: &str = "meaning";
        pub const RELATION: &str = "relation";
        pub const CONSTRAINT: &str = "constraint";
        pub const EXPR: &str = "expr";
        pub const STMT: &str = "stmt";
        pub const FUNCTION: &str = "function";
    }

    /// `Type` discriminants.
    pub mod type_discriminant {
        pub const PRIMITIVE: u32 = 0;
        pub const TUPLE: u32 = 1;
        pub const ARRAY: u32 = 2;
        pub const VECTOR: u32 = 3;
        pub const STRUCT: u32 = 4;
        pub const ENUM: u32 = 5;
        pub const OPTION: u32 = 6;
        pub const RESULT: u32 = 7;
        pub const FUNCTION: u32 = 8;
        pub const REFERENCE: u32 = 9;
        pub const CAPABILITY: u32 = 10;
        pub const SEMANTIC: u32 = 11;
        pub const HASH256: u32 = 12;
    }

    /// `SemanticDomain` discriminants.
    pub mod semantic_domain {
        pub const MATERIAL: u32 = 0;
        pub const SYMBOL: u32 = 1;
        pub const MEANING: u32 = 2;
    }

    /// Boolean / option discriminants (`u32`).
    pub mod boolean {
        pub const FALSE: u32 = 0;
        pub const TRUE: u32 = 1;
    }

    /// `Mutability` discriminants.
    pub mod mutability {
        pub const IMMUTABLE: u32 = 0;
        pub const MUTABLE: u32 = 1;
    }

    /// `MaterialState` discriminants.
    pub mod material_state {
        pub const UNDECLARED: u32 = 0;
        pub const DECLARED: u32 = 1;
    }

    /// `Provenance` option discriminants.
    pub mod provenance {
        pub const NONE: u32 = 0;
        pub const SOME: u32 = 1;
    }

    /// `SymbolNode::source` option discriminants.
    pub mod symbol_source {
        pub const NONE: u32 = 0;
        pub const SOME: u32 = 1;
    }

    /// `KsirExpr` discriminants (existing values frozen; append only).
    pub mod expr {
        pub const INT: u32 = 0;
        pub const BOOL: u32 = 1;
        pub const STR: u32 = 2;
        pub const BYTES: u32 = 3;
        pub const VAR: u32 = 4;
        pub const BINARY: u32 = 5;
        pub const HASH: u32 = 6;
        pub const CALL: u32 = 7;
        pub const CAP_CALL: u32 = 8;
        pub const UNARY: u32 = 9;
        pub const STRUCT_PACK: u32 = 10;
        pub const STRUCT_GET: u32 = 11;
        pub const ENUM_MAKE: u32 = 12;
        pub const ENUM_CASE: u32 = 13;
        pub const ENUM_PAYLOAD: u32 = 14;
        pub const TUPLE_PACK: u32 = 15;
        pub const TUPLE_GET: u32 = 16;
        pub const ARRAY_NEW: u32 = 17;
        pub const ARRAY_GET: u32 = 18;
        pub const ARRAY_SET: u32 = 19;
        pub const BIT_OP: u32 = 20;
        pub const BYTES_BUILTIN: u32 = 21;
        /// Number of discriminants; unknown codes must be rejected fail-closed.
        // MSRV 1.85.0's dead-code lint does not count uses inside `const _: ()` blocks.
        #[allow(dead_code)]
        pub const COUNT: u32 = 22;
    }

    /// `KsirBitOp` discriminants (ADR-038; append only).
    pub mod bit_op {
        pub const AND: u32 = 0;
        pub const OR: u32 = 1;
        pub const XOR: u32 = 2;
        pub const SHL: u32 = 3;
        pub const SHR: u32 = 4;
        /// Number of discriminants; unknown codes must be rejected fail-closed.
        // MSRV 1.85.0's dead-code lint does not count uses inside `const _: ()` blocks.
        #[allow(dead_code)]
        pub const COUNT: u32 = 5;
    }

    /// `KsirBytesBuiltin` discriminants (ADR-038; append only).
    pub mod bytes_builtin {
        pub const LEN: u32 = 0;
        pub const GET: u32 = 1;
        pub const SLICE: u32 = 2;
        pub const CONCAT: u32 = 3;
        /// Number of discriminants; unknown codes must be rejected fail-closed.
        // MSRV 1.85.0's dead-code lint does not count uses inside `const _: ()` blocks.
        #[allow(dead_code)]
        pub const COUNT: u32 = 4;
    }

    /// `KsirBinaryOp` discriminants (existing values frozen; append only).
    pub mod binary_op {
        pub const ADD: u32 = 0;
        pub const SUB: u32 = 1;
        pub const MUL: u32 = 2;
        pub const DIV: u32 = 3;
        pub const EQ: u32 = 4;
        pub const LT: u32 = 5;
        pub const REM: u32 = 6;
        pub const NE: u32 = 7;
        pub const LE: u32 = 8;
        pub const GE: u32 = 9;
        pub const AND: u32 = 10;
        pub const OR: u32 = 11;
        /// Number of discriminants; unknown codes must be rejected fail-closed.
        // MSRV 1.85.0's dead-code lint does not count uses inside `const _: ()` blocks.
        #[allow(dead_code)]
        pub const COUNT: u32 = 12;
    }

    /// `KsirUnaryOp` discriminants.
    pub mod unary_op {
        pub const NOT: u32 = 0;
        /// Number of discriminants; unknown codes must be rejected fail-closed.
        // MSRV 1.85.0's dead-code lint does not count uses inside `const _: ()` blocks.
        #[allow(dead_code)]
        pub const COUNT: u32 = 1;
    }

    /// `KsirStmt` discriminants.
    pub mod stmt {
        pub const LET: u32 = 0;
        pub const RETURN: u32 = 1;
        pub const IF: u32 = 2;
    }

    /// `HarmonyRelationKind` labels.
    pub mod relation_kind {
        pub const MATERIAL_SYMBOL: &str = "material_symbol";
        pub const SYMBOL_MEANING: &str = "symbol_meaning";
        pub const MATERIAL_MEANING: &str = "material_meaning";
        pub const CROSS_SOURCE: &str = "cross_source";
    }

    /// `MeaningAuthority` labels.
    pub mod authority {
        pub const DECLARED: &str = "Declared";
        pub const DERIVED: &str = "Derived";
        pub const AUTHORIZED: &str = "Authorized";
        pub const VERIFIED: &str = "Verified";
    }

    /// `RepresentationKind` labels. `CUSTOM` is a tag followed by a name string;
    /// `NAMES` contains only the nine fixed representations in index order.
    pub mod representation {
        pub const CUSTOM: &str = "Custom";
        pub const NAMES: [&str; 9] = [
            "Scalar",
            "Vector",
            "Matrix",
            "Tensor",
            "Graph",
            "Text",
            "Image",
            "Audio",
            "StructuredData",
        ];
    }

    /// Capability authorization-chain limits.
    pub mod capability {
        /// Highest legal delegation policy bitmask (4 bits).
        pub const MAX_DELEGATION_POLICY: u8 = 0x0F;
    }

    /// `PrimitiveType` labels.
    pub mod primitive {
        pub const UNIT: &str = "unit";
        pub const BOOL: &str = "bool";
        pub const I8: &str = "i8";
        pub const I16: &str = "i16";
        pub const I32: &str = "i32";
        pub const I64: &str = "i64";
        pub const U8: &str = "u8";
        pub const U16: &str = "u16";
        pub const U32: &str = "u32";
        pub const U64: &str = "u64";
        pub const F32: &str = "f32";
        pub const F64: &str = "f64";
        pub const STRING: &str = "string";
        pub const BYTES: &str = "bytes";
    }
}

const KSIR_DOMAIN_PREFIX: [u8; 11] = *b"KNOT-KSIR-V";
const KSIR_DOMAIN_SUFFIX: u8 = b'\n';
const KSIR_HASH_DOMAIN_LEN: usize = KSIR_DOMAIN_PREFIX.len() + crate::KSIR_VERSION.len() + 1;
const KSIR_HASH_DOMAIN_BYTES: [u8; KSIR_HASH_DOMAIN_LEN] = build_hash_domain();

/// Canonical hash domain, derived from [`crate::KSIR_VERSION`] (§14.2).
///
/// A KSIR version bump automatically changes this prefix, so canonical bytes
/// and hashes from different KSIR versions can never be mistaken for each other.
pub(super) const KSIR_HASH_DOMAIN: &[u8] = &KSIR_HASH_DOMAIN_BYTES;

const _: () = assert!(!crate::KSIR_VERSION.is_empty());

const fn build_hash_domain() -> [u8; KSIR_HASH_DOMAIN_LEN] {
    let mut out = [0u8; KSIR_HASH_DOMAIN_LEN];
    let mut i = 0;
    while i < KSIR_DOMAIN_PREFIX.len() {
        out[i] = KSIR_DOMAIN_PREFIX[i];
        i += 1;
    }
    let version = crate::KSIR_VERSION.as_bytes();
    let mut j = 0;
    while j < version.len() {
        out[i + j] = version[j];
        j += 1;
    }
    out[i + version.len()] = KSIR_DOMAIN_SUFFIX;
    out
}

// MSRV 1.85.0's dead-code lint does not count uses inside `const _: ()` blocks.
#[allow(dead_code)]
const fn str_eq(a: &str, b: &str) -> bool {
    let left = a.as_bytes();
    let right = b.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut i = 0;
    while i < left.len() {
        if left[i] != right[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Shared `KsirBinaryOp` discriminant mapping (single source of truth for the
/// canonical encoder and the fail-closed decoder).
pub(super) const fn binary_op_code(op: KsirBinaryOp) -> u32 {
    match op {
        KsirBinaryOp::Add => table::binary_op::ADD,
        KsirBinaryOp::Sub => table::binary_op::SUB,
        KsirBinaryOp::Mul => table::binary_op::MUL,
        KsirBinaryOp::Div => table::binary_op::DIV,
        KsirBinaryOp::Rem => table::binary_op::REM,
        KsirBinaryOp::Eq => table::binary_op::EQ,
        KsirBinaryOp::Ne => table::binary_op::NE,
        KsirBinaryOp::Lt => table::binary_op::LT,
        KsirBinaryOp::Le => table::binary_op::LE,
        KsirBinaryOp::Ge => table::binary_op::GE,
        KsirBinaryOp::And => table::binary_op::AND,
        KsirBinaryOp::Or => table::binary_op::OR,
    }
}

/// Fail-closed inverse of [`binary_op_code`].
pub(super) const fn binary_op_from_code(code: u32) -> Option<KsirBinaryOp> {
    Some(match code {
        table::binary_op::ADD => KsirBinaryOp::Add,
        table::binary_op::SUB => KsirBinaryOp::Sub,
        table::binary_op::MUL => KsirBinaryOp::Mul,
        table::binary_op::DIV => KsirBinaryOp::Div,
        table::binary_op::REM => KsirBinaryOp::Rem,
        table::binary_op::EQ => KsirBinaryOp::Eq,
        table::binary_op::NE => KsirBinaryOp::Ne,
        table::binary_op::LT => KsirBinaryOp::Lt,
        table::binary_op::LE => KsirBinaryOp::Le,
        table::binary_op::GE => KsirBinaryOp::Ge,
        table::binary_op::AND => KsirBinaryOp::And,
        table::binary_op::OR => KsirBinaryOp::Or,
        _ => return None,
    })
}

/// Shared `KsirUnaryOp` discriminant mapping.
pub(super) const fn unary_op_code(op: KsirUnaryOp) -> u32 {
    match op {
        KsirUnaryOp::Not => table::unary_op::NOT,
    }
}

/// Fail-closed inverse of [`unary_op_code`].
pub(super) const fn unary_op_from_code(code: u32) -> Option<KsirUnaryOp> {
    Some(match code {
        table::unary_op::NOT => KsirUnaryOp::Not,
        _ => return None,
    })
}

/// Shared `KsirBitOp` discriminant mapping (ADR-038).
pub(super) const fn bit_op_code(op: KsirBitOp) -> u32 {
    match op {
        KsirBitOp::And => table::bit_op::AND,
        KsirBitOp::Or => table::bit_op::OR,
        KsirBitOp::Xor => table::bit_op::XOR,
        KsirBitOp::Shl => table::bit_op::SHL,
        KsirBitOp::Shr => table::bit_op::SHR,
    }
}

/// Fail-closed inverse of [`bit_op_code`].
pub(super) const fn bit_op_from_code(code: u32) -> Option<KsirBitOp> {
    Some(match code {
        table::bit_op::AND => KsirBitOp::And,
        table::bit_op::OR => KsirBitOp::Or,
        table::bit_op::XOR => KsirBitOp::Xor,
        table::bit_op::SHL => KsirBitOp::Shl,
        table::bit_op::SHR => KsirBitOp::Shr,
        _ => return None,
    })
}

/// Shared `KsirBytesBuiltin` discriminant mapping (ADR-038).
pub(super) const fn bytes_builtin_code(op: KsirBytesBuiltin) -> u32 {
    match op {
        KsirBytesBuiltin::Len => table::bytes_builtin::LEN,
        KsirBytesBuiltin::Get => table::bytes_builtin::GET,
        KsirBytesBuiltin::Slice => table::bytes_builtin::SLICE,
        KsirBytesBuiltin::Concat => table::bytes_builtin::CONCAT,
    }
}

/// Fail-closed inverse of [`bytes_builtin_code`].
pub(super) const fn bytes_builtin_from_code(code: u32) -> Option<KsirBytesBuiltin> {
    Some(match code {
        table::bytes_builtin::LEN => KsirBytesBuiltin::Len,
        table::bytes_builtin::GET => KsirBytesBuiltin::Get,
        table::bytes_builtin::SLICE => KsirBytesBuiltin::Slice,
        table::bytes_builtin::CONCAT => KsirBytesBuiltin::Concat,
        _ => return None,
    })
}

// MSRV 1.85.0 dead-code lint ignores uses inside `const _: ()` blocks.
#[allow(dead_code)]
const fn binary_op_code_round_trip(code: u32) -> Option<u32> {
    match binary_op_from_code(code) {
        Some(op) => Some(binary_op_code(op)),
        None => None,
    }
}

// MSRV 1.85.0 dead-code lint ignores uses inside `const _: ()` blocks.
#[allow(dead_code)]
const fn unary_op_code_round_trip(code: u32) -> Option<u32> {
    match unary_op_from_code(code) {
        Some(op) => Some(unary_op_code(op)),
        None => None,
    }
}

// MSRV 1.85.0 dead-code lint ignores uses inside `const _: ()` blocks.
#[allow(dead_code)]
const fn bit_op_code_round_trip(code: u32) -> Option<u32> {
    match bit_op_from_code(code) {
        Some(op) => Some(bit_op_code(op)),
        None => None,
    }
}

// MSRV 1.85.0 dead-code lint ignores uses inside `const _: ()` blocks.
#[allow(dead_code)]
const fn bytes_builtin_code_round_trip(code: u32) -> Option<u32> {
    match bytes_builtin_from_code(code) {
        Some(op) => Some(bytes_builtin_code(op)),
        None => None,
    }
}

// Compile-time proof that every operator discriminant is unique, has an exact
// inverse, and that unknown codes fail closed (§14.2, fail-closed codec).
const _: () = {
    let codes = [
        table::binary_op::ADD,
        table::binary_op::SUB,
        table::binary_op::MUL,
        table::binary_op::DIV,
        table::binary_op::REM,
        table::binary_op::EQ,
        table::binary_op::NE,
        table::binary_op::LT,
        table::binary_op::LE,
        table::binary_op::GE,
        table::binary_op::AND,
        table::binary_op::OR,
    ];
    assert!(codes.len() as u32 == table::binary_op::COUNT);
    let variants = [
        binary_op_code(KsirBinaryOp::Add),
        binary_op_code(KsirBinaryOp::Sub),
        binary_op_code(KsirBinaryOp::Mul),
        binary_op_code(KsirBinaryOp::Div),
        binary_op_code(KsirBinaryOp::Rem),
        binary_op_code(KsirBinaryOp::Eq),
        binary_op_code(KsirBinaryOp::Ne),
        binary_op_code(KsirBinaryOp::Lt),
        binary_op_code(KsirBinaryOp::Le),
        binary_op_code(KsirBinaryOp::Ge),
        binary_op_code(KsirBinaryOp::And),
        binary_op_code(KsirBinaryOp::Or),
    ];
    let mut i = 0;
    while i < codes.len() {
        let code = codes[i];
        assert!(code == variants[i]);
        match binary_op_code_round_trip(code) {
            Some(back) => assert!(back == code),
            None => panic!("binary op discriminant has no inverse"),
        }
        let mut j = i + 1;
        while j < codes.len() {
            assert!(codes[j] != code);
            j += 1;
        }
        i += 1;
    }
    assert!(binary_op_code_round_trip(table::binary_op::COUNT).is_none());
    assert!(unary_op_code(KsirUnaryOp::Not) == table::unary_op::NOT);
    match unary_op_code_round_trip(table::unary_op::NOT) {
        Some(back) => assert!(back == table::unary_op::NOT),
        None => panic!("unary op discriminant has no inverse"),
    }
    assert!(unary_op_code_round_trip(table::unary_op::COUNT).is_none());

    let bit_codes = [
        table::bit_op::AND,
        table::bit_op::OR,
        table::bit_op::XOR,
        table::bit_op::SHL,
        table::bit_op::SHR,
    ];
    assert!(bit_codes.len() as u32 == table::bit_op::COUNT);
    let bit_variants = [
        bit_op_code(KsirBitOp::And),
        bit_op_code(KsirBitOp::Or),
        bit_op_code(KsirBitOp::Xor),
        bit_op_code(KsirBitOp::Shl),
        bit_op_code(KsirBitOp::Shr),
    ];
    let mut i = 0;
    while i < bit_codes.len() {
        let code = bit_codes[i];
        assert!(code == bit_variants[i]);
        match bit_op_code_round_trip(code) {
            Some(back) => assert!(back == code),
            None => panic!("bit op discriminant has no inverse"),
        }
        let mut j = i + 1;
        while j < bit_codes.len() {
            assert!(bit_codes[j] != code);
            j += 1;
        }
        i += 1;
    }
    assert!(bit_op_code_round_trip(table::bit_op::COUNT).is_none());

    let bytes_codes = [
        table::bytes_builtin::LEN,
        table::bytes_builtin::GET,
        table::bytes_builtin::SLICE,
        table::bytes_builtin::CONCAT,
    ];
    assert!(bytes_codes.len() as u32 == table::bytes_builtin::COUNT);
    let bytes_variants = [
        bytes_builtin_code(KsirBytesBuiltin::Len),
        bytes_builtin_code(KsirBytesBuiltin::Get),
        bytes_builtin_code(KsirBytesBuiltin::Slice),
        bytes_builtin_code(KsirBytesBuiltin::Concat),
    ];
    let mut i = 0;
    while i < bytes_codes.len() {
        let code = bytes_codes[i];
        assert!(code == bytes_variants[i]);
        match bytes_builtin_code_round_trip(code) {
            Some(back) => assert!(back == code),
            None => panic!("bytes builtin discriminant has no inverse"),
        }
        let mut j = i + 1;
        while j < bytes_codes.len() {
            assert!(bytes_codes[j] != code);
            j += 1;
        }
        i += 1;
    }
    assert!(bytes_builtin_code_round_trip(table::bytes_builtin::COUNT).is_none());
};

// Compile-time proof that every `KsirExpr` discriminant is unique and that
// the return code of the canonical encoder is strictly below `COUNT`.
const _: () = {
    let codes = [
        table::expr::INT,
        table::expr::BOOL,
        table::expr::STR,
        table::expr::BYTES,
        table::expr::VAR,
        table::expr::BINARY,
        table::expr::HASH,
        table::expr::CALL,
        table::expr::CAP_CALL,
        table::expr::UNARY,
        table::expr::STRUCT_PACK,
        table::expr::STRUCT_GET,
        table::expr::ENUM_MAKE,
        table::expr::ENUM_CASE,
        table::expr::ENUM_PAYLOAD,
        table::expr::TUPLE_PACK,
        table::expr::TUPLE_GET,
        table::expr::ARRAY_NEW,
        table::expr::ARRAY_GET,
        table::expr::ARRAY_SET,
        table::expr::BIT_OP,
        table::expr::BYTES_BUILTIN,
    ];
    assert!(codes.len() as u32 == table::expr::COUNT);
    let mut i = 0;
    while i < codes.len() {
        assert!(codes[i] < table::expr::COUNT);
        let mut j = i + 1;
        while j < codes.len() {
            assert!(codes[j] != codes[i]);
            j += 1;
        }
        i += 1;
    }
};

// Compile-time checks that the shared label table matches the domain crates.
const _: () = {
    assert!(str_eq(PrimitiveType::Unit.as_str(), table::primitive::UNIT));
    assert!(str_eq(PrimitiveType::Bool.as_str(), table::primitive::BOOL));
    assert!(str_eq(PrimitiveType::I8.as_str(), table::primitive::I8));
    assert!(str_eq(PrimitiveType::I16.as_str(), table::primitive::I16));
    assert!(str_eq(PrimitiveType::I32.as_str(), table::primitive::I32));
    assert!(str_eq(PrimitiveType::I64.as_str(), table::primitive::I64));
    assert!(str_eq(PrimitiveType::U8.as_str(), table::primitive::U8));
    assert!(str_eq(PrimitiveType::U16.as_str(), table::primitive::U16));
    assert!(str_eq(PrimitiveType::U32.as_str(), table::primitive::U32));
    assert!(str_eq(PrimitiveType::U64.as_str(), table::primitive::U64));
    assert!(str_eq(PrimitiveType::F32.as_str(), table::primitive::F32));
    assert!(str_eq(PrimitiveType::F64.as_str(), table::primitive::F64));
    assert!(str_eq(
        PrimitiveType::String.as_str(),
        table::primitive::STRING
    ));
    assert!(str_eq(
        PrimitiveType::Bytes.as_str(),
        table::primitive::BYTES
    ));
    assert!(str_eq(
        crate::HarmonyRelationKind::MaterialSymbol.as_str(),
        table::relation_kind::MATERIAL_SYMBOL
    ));
    assert!(str_eq(
        crate::HarmonyRelationKind::SymbolMeaning.as_str(),
        table::relation_kind::SYMBOL_MEANING
    ));
    assert!(str_eq(
        crate::HarmonyRelationKind::MaterialMeaning.as_str(),
        table::relation_kind::MATERIAL_MEANING
    ));
    assert!(str_eq(
        crate::HarmonyRelationKind::CrossSource.as_str(),
        table::relation_kind::CROSS_SOURCE
    ));
    assert!(str_eq(
        knot_meaning::MeaningAuthority::Declared.as_str(),
        table::authority::DECLARED
    ));
    assert!(str_eq(
        knot_meaning::MeaningAuthority::Derived.as_str(),
        table::authority::DERIVED
    ));
    assert!(str_eq(
        knot_meaning::MeaningAuthority::Authorized.as_str(),
        table::authority::AUTHORIZED
    ));
    assert!(str_eq(
        knot_meaning::MeaningAuthority::Verified.as_str(),
        table::authority::VERIFIED
    ));
};

/// Encode a fixed `RepresentationKind` label; `Custom` has no fixed label.
pub(super) fn representation_label(kind: &RepresentationKind) -> Option<&'static str> {
    let index = match kind {
        RepresentationKind::Scalar => 0,
        RepresentationKind::Vector => 1,
        RepresentationKind::Matrix => 2,
        RepresentationKind::Tensor => 3,
        RepresentationKind::Graph => 4,
        RepresentationKind::Text => 5,
        RepresentationKind::Image => 6,
        RepresentationKind::Audio => 7,
        RepresentationKind::StructuredData => 8,
        RepresentationKind::Custom(_) => return None,
    };
    table::representation::NAMES.get(index).copied()
}

/// Decode only a known fixed representation label (never fall back to `Custom`).
pub(super) fn representation_from_label(label: &str) -> Option<RepresentationKind> {
    let index = table::representation::NAMES
        .iter()
        .position(|name| *name == label)?;
    Some(match index {
        0 => RepresentationKind::Scalar,
        1 => RepresentationKind::Vector,
        2 => RepresentationKind::Matrix,
        3 => RepresentationKind::Tensor,
        4 => RepresentationKind::Graph,
        5 => RepresentationKind::Text,
        6 => RepresentationKind::Image,
        7 => RepresentationKind::Audio,
        8 => RepresentationKind::StructuredData,
        _ => return None,
    })
}

struct Writer(Vec<u8>);

impl Writer {
    fn new() -> Self {
        let mut writer = Self(Vec::new());
        writer.raw(KSIR_HASH_DOMAIN);
        writer
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    fn tag(&mut self, tag: &str) {
        self.raw(tag.as_bytes());
        self.raw(b"\n");
    }

    fn u64(&mut self, value: u64) {
        self.raw(&value.to_le_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.raw(&value.to_le_bytes());
    }

    fn u8(&mut self, value: u8) {
        self.raw(&[value]);
    }

    fn str(&mut self, value: &str) {
        self.u64(value.len() as u64);
        self.raw(value.as_bytes());
    }

    fn bytes(&mut self, value: &[u8]) {
        self.u64(value.len() as u64);
        self.raw(value);
    }

    fn opt_str(&mut self, value: &Option<String>) {
        match value {
            Some(text) => {
                self.u32(table::boolean::TRUE);
                self.str(text);
            }
            None => self.u32(table::boolean::FALSE),
        }
    }

    fn opt_u32(&mut self, value: &Option<u32>) {
        match value {
            Some(number) => {
                self.u32(table::boolean::TRUE);
                self.u32(*number);
            }
            None => self.u32(table::boolean::FALSE),
        }
    }

    fn span(&mut self, span: knot_diagnostics::Span) {
        self.u32(span.source_id.0);
        self.u32(span.start);
        self.u32(span.end);
    }

    fn finish(self) -> Vec<u8> {
        self.0
    }
}

fn write_header(w: &mut Writer, header: &KsirHeader) {
    w.tag(table::tag::HEADER);
    w.str(&header.ksir_version);
    w.str(&header.module_id);
    w.str(&header.source_hash);
    w.u32(header.target_abi.into());
}

fn write_budget(w: &mut Writer, budget: &BudgetSpec) {
    w.tag(table::tag::BUDGET);
    w.u64(budget.fuel);
    w.u64(budget.memory);
    w.u64(budget.timeout);
    w.u64(budget.input);
    w.u64(budget.output);
    w.u32(budget.capcalls);
}

fn write_capability(w: &mut Writer, capability: &CapabilitySpec) {
    w.tag(table::tag::CAPABILITY);
    w.str(&capability.id);
    w.str(&capability.operation);
    w.str(&capability.resource);
    w.u64(capability.quota);
    w.str(&capability.scope);
    w.u64(capability.expiry);
    w.u8(capability.delegation_policy);
    w.str(&capability.revocation_id);
    w.str(&capability.authorization_source);
}

fn write_primitive(w: &mut Writer, primitive: PrimitiveType) {
    w.str(primitive.as_str());
}

fn write_type(w: &mut Writer, ty: &Type) {
    w.tag(table::tag::TYPE);
    match ty {
        Type::Primitive(primitive) => {
            w.u32(table::type_discriminant::PRIMITIVE);
            write_primitive(w, *primitive);
        }
        Type::Tuple(fields) => {
            w.u32(table::type_discriminant::TUPLE);
            w.u64(fields.len() as u64);
            for field in fields {
                write_type(w, field);
            }
        }
        Type::Array(inner, len) => {
            w.u32(table::type_discriminant::ARRAY);
            write_type(w, inner);
            w.u64(*len as u64);
        }
        Type::Vector(inner) => {
            w.u32(table::type_discriminant::VECTOR);
            write_type(w, inner);
        }
        Type::Struct(struct_ty) => {
            w.u32(table::type_discriminant::STRUCT);
            w.str(&struct_ty.name);
            w.u64(struct_ty.fields.len() as u64);
            for (name, field) in &struct_ty.fields {
                w.str(name);
                write_type(w, field);
            }
        }
        Type::Enum(enum_ty) => {
            w.u32(table::type_discriminant::ENUM);
            w.str(&enum_ty.name);
            w.u64(enum_ty.variants.len() as u64);
            for (name, payload) in &enum_ty.variants {
                w.str(name);
                w.u64(payload.len() as u64);
                for item in payload {
                    write_type(w, item);
                }
            }
        }
        Type::Option(inner) => {
            w.u32(table::type_discriminant::OPTION);
            write_type(w, inner);
        }
        Type::Result(ok, err) => {
            w.u32(table::type_discriminant::RESULT);
            write_type(w, ok);
            write_type(w, err);
        }
        Type::Function(func) => {
            w.u32(table::type_discriminant::FUNCTION);
            w.u64(func.params.len() as u64);
            for param in &func.params {
                write_type(w, param);
            }
            write_type(w, &func.returns);
        }
        Type::Reference(inner) => {
            w.u32(table::type_discriminant::REFERENCE);
            write_type(w, inner);
        }
        Type::Capability(cap) => {
            w.u32(table::type_discriminant::CAPABILITY);
            w.str(&cap.operation);
            w.str(&cap.resource);
        }
        Type::Semantic(SemanticType { domain, type_id }) => {
            w.u32(table::type_discriminant::SEMANTIC);
            let domain_code = match domain {
                SemanticDomain::Material => table::semantic_domain::MATERIAL,
                SemanticDomain::Symbol => table::semantic_domain::SYMBOL,
                SemanticDomain::Meaning => table::semantic_domain::MEANING,
            };
            w.u32(domain_code);
            w.str(&type_id.0);
        }
        Type::Hash256 => w.u32(table::type_discriminant::HASH256),
    }
}

fn write_material(w: &mut Writer, node: &MaterialNode) {
    w.tag(table::tag::MATERIAL);
    w.str(&node.id.0);
    w.str(&node.type_id.0);
    w.span(node.span);
    w.u64(node.effects);
    w.u64(node.properties.len() as u64);
    for property in &node.properties {
        w.str(&property.property_id);
        write_type(w, &property.value_type);
        let mutability = match property.mutability {
            Mutability::Immutable => table::mutability::IMMUTABLE,
            Mutability::Mutable => table::mutability::MUTABLE,
        };
        w.u32(mutability);
    }
    match &node.state {
        MaterialState::Undeclared => w.u32(table::material_state::UNDECLARED),
        MaterialState::Declared(name) => {
            w.u32(table::material_state::DECLARED);
            w.str(name);
        }
    }
    match &node.provenance {
        None => w.u32(table::provenance::NONE),
        Some(Provenance {
            source,
            description,
        }) => {
            w.u32(table::provenance::SOME);
            w.str(source);
            w.str(description);
        }
    }
}

fn write_symbol(w: &mut Writer, node: &SymbolNode) {
    w.tag(table::tag::SYMBOL);
    w.str(&node.id.0);
    w.str(&node.type_id.0);
    w.span(node.span);
    match &node.representation {
        RepresentationKind::Custom(name) => {
            w.str(table::representation::CUSTOM);
            w.str(name);
        }
        other => {
            if let Some(label) = representation_label(other) {
                w.str(label);
            }
        }
    }
    match &node.source {
        None => w.u32(table::symbol_source::NONE),
        Some(id) => {
            w.u32(table::symbol_source::SOME);
            w.str(&id.0);
        }
    }
    w.u64(node.properties.len() as u64);
    for property in &node.properties {
        w.str(&property.property_id);
        write_type(w, &property.value_type);
    }
}

fn write_meaning(w: &mut Writer, node: &MeaningNode) {
    w.tag(table::tag::MEANING);
    w.str(&node.id.0);
    w.str(&node.type_id.0);
    w.span(node.span);
    w.str(&node.intent.goal.description);
    w.str(&node.intent.scope.target.0);
    w.u32(node.intent.priority.0);
    w.str(node.authority.as_str());
    w.u64(node.conditions.len() as u64);
    for condition in &node.conditions {
        w.str(&condition.description);
    }
    w.u64(node.evidence_policy.allowed_effects);
    w.u32(bool_to_code(node.evidence_policy.require_runtime_check));
}

fn bool_to_code(value: bool) -> u32 {
    if value {
        table::boolean::TRUE
    } else {
        table::boolean::FALSE
    }
}

fn write_relation(w: &mut Writer, relation: &HarmonyRelation) {
    w.tag(table::tag::RELATION);
    w.str(&relation.id.0);
    w.str(&relation.source.0);
    w.str(&relation.target.0);
    w.str(relation.kind.as_str());
    w.str(&relation.mapping.rule);
    w.u32(bool_to_code(relation.mapping.declared));
    w.u64(relation.constraints.len() as u64);
    for id in &relation.constraints {
        w.str(&id.0);
    }
    w.span(relation.span);
}

fn write_constraint(w: &mut Writer, constraint: &HarmonyConstraint) {
    w.tag(table::tag::CONSTRAINT);
    w.str(&constraint.id.0);
    w.str(&constraint.subject.0);
    w.u64(constraint.required_effect);
    w.opt_u32(&constraint.required_capability);
    w.opt_str(&constraint.condition);
    w.u32(bool_to_code(constraint.mandatory));
    w.u64(constraint.evidence_policy);
    w.span(constraint.span);
}

fn write_expr(w: &mut Writer, expr: &KsirExpr) {
    w.tag(table::tag::EXPR);
    match expr {
        KsirExpr::Int(value, ty, span) => {
            w.u32(table::expr::INT);
            w.u64(*value);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Bool(value, ty, span) => {
            w.u32(table::expr::BOOL);
            w.u32(bool_to_code(*value));
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Str(value, ty, span) => {
            w.u32(table::expr::STR);
            w.str(value);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Bytes(value, ty, span) => {
            w.u32(table::expr::BYTES);
            w.bytes(value);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Var(name, ty, span) => {
            w.u32(table::expr::VAR);
            w.str(name);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Unary { op, expr, ty, span } => {
            w.u32(table::expr::UNARY);
            w.u32(unary_op_code(*op));
            write_expr(w, expr);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Binary {
            op,
            lhs,
            rhs,
            ty,
            span,
        } => {
            w.u32(table::expr::BINARY);
            w.u32(binary_op_code(*op));
            write_expr(w, lhs);
            write_expr(w, rhs);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Hash(inner, ty, span) => {
            w.u32(table::expr::HASH);
            write_expr(w, inner);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::CapCall {
            index,
            arg,
            ty,
            span,
        } => {
            w.u32(table::expr::CAP_CALL);
            w.u32(*index);
            write_expr(w, arg);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::Call {
            name,
            args,
            ty,
            span,
        } => {
            w.u32(table::expr::CALL);
            w.str(name);
            w.u64(args.len() as u64);
            for arg in args {
                write_expr(w, arg);
            }
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::StructPack(name, fields, ty, span) => {
            w.u32(table::expr::STRUCT_PACK);
            w.str(name);
            w.u64(fields.len() as u64);
            for (field_name, expr) in fields {
                w.str(field_name);
                write_expr(w, expr);
            }
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::StructGet(expr, field, ty, span) => {
            w.u32(table::expr::STRUCT_GET);
            write_expr(w, expr);
            w.str(field);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::EnumMake(name, variant, payload, ty, span) => {
            w.u32(table::expr::ENUM_MAKE);
            w.str(name);
            w.str(variant);
            match payload {
                Some(expr) => {
                    w.u32(table::boolean::TRUE);
                    write_expr(w, expr);
                }
                None => w.u32(table::boolean::FALSE),
            }
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::EnumCase(expr, ty, span) => {
            w.u32(table::expr::ENUM_CASE);
            write_expr(w, expr);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::EnumPayload(expr, name, variant, ty, span) => {
            w.u32(table::expr::ENUM_PAYLOAD);
            write_expr(w, expr);
            w.str(name);
            w.str(variant);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::TuplePack(items, ty, span) => {
            w.u32(table::expr::TUPLE_PACK);
            w.u64(items.len() as u64);
            for item in items {
                write_expr(w, item);
            }
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::TupleGet(expr, index, ty, span) => {
            w.u32(table::expr::TUPLE_GET);
            write_expr(w, expr);
            w.u32(*index);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::ArrayNew(items, ty, span) => {
            w.u32(table::expr::ARRAY_NEW);
            w.u64(items.len() as u64);
            for item in items {
                write_expr(w, item);
            }
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::ArrayGet(array, index, ty, span) => {
            w.u32(table::expr::ARRAY_GET);
            write_expr(w, array);
            write_expr(w, index);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::ArraySet(array, index, value, ty, span) => {
            w.u32(table::expr::ARRAY_SET);
            write_expr(w, array);
            write_expr(w, index);
            write_expr(w, value);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::BitOp {
            op,
            lhs,
            rhs,
            ty,
            span,
        } => {
            w.u32(table::expr::BIT_OP);
            w.u32(bit_op_code(*op));
            write_expr(w, lhs);
            write_expr(w, rhs);
            write_type(w, ty);
            w.span(*span);
        }
        KsirExpr::BytesBuiltin { op, args, ty, span } => {
            w.u32(table::expr::BYTES_BUILTIN);
            w.u32(bytes_builtin_code(*op));
            w.u64(args.len() as u64);
            for arg in args {
                write_expr(w, arg);
            }
            write_type(w, ty);
            w.span(*span);
        }
    }
}

fn write_stmt(w: &mut Writer, stmt: &KsirStmt) {
    w.tag(table::tag::STMT);
    match stmt {
        KsirStmt::Let {
            name,
            ty,
            value,
            span,
        } => {
            w.u32(table::stmt::LET);
            w.str(name);
            write_type(w, ty);
            write_expr(w, value);
            w.span(*span);
        }
        KsirStmt::Return { value, span } => {
            w.u32(table::stmt::RETURN);
            match value {
                Some(expr) => {
                    w.u32(table::boolean::TRUE);
                    write_expr(w, expr);
                }
                None => w.u32(table::boolean::FALSE),
            }
            w.span(*span);
        }
        KsirStmt::If {
            condition,
            then_body,
            else_body,
            span,
        } => {
            w.u32(table::stmt::IF);
            write_expr(w, condition);
            w.u64(then_body.len() as u64);
            for item in then_body {
                write_stmt(w, item);
            }
            w.u64(else_body.len() as u64);
            for item in else_body {
                write_stmt(w, item);
            }
            w.span(*span);
        }
    }
}

fn write_function(w: &mut Writer, function: &KsirFunction) {
    w.tag(table::tag::FUNCTION);
    w.u32(function.id.0);
    w.str(&function.name);
    w.u64(function.effects);
    w.span(function.span);
    w.u64(function.params.len() as u64);
    for KsirParam { name, ty } in &function.params {
        w.str(name);
        write_type(w, ty);
    }
    w.u64(function.returns.len() as u64);
    for ty in &function.returns {
        write_type(w, ty);
    }
    w.u64(function.body.len() as u64);
    for stmt in &function.body {
        write_stmt(w, stmt);
    }
}

/// Produce deterministic canonical bytes for a KSIR module.
pub fn canonical_bytes(module: &KsirModule) -> Vec<u8> {
    let mut w = Writer::new();
    write_header(&mut w, &module.header);
    w.u64(module.effects);
    write_budget(&mut w, &module.budget);
    w.u64(module.capabilities.len() as u64);
    for capability in &module.capabilities {
        write_capability(&mut w, capability);
    }
    w.u64(module.materials.len() as u64);
    for node in &module.materials {
        write_material(&mut w, node);
    }
    w.u64(module.symbols.len() as u64);
    for node in &module.symbols {
        write_symbol(&mut w, node);
    }
    w.u64(module.meanings.len() as u64);
    for node in &module.meanings {
        write_meaning(&mut w, node);
    }
    w.u64(module.relations.len() as u64);
    for relation in &module.relations {
        write_relation(&mut w, relation);
    }
    w.u64(module.constraints.len() as u64);
    for constraint in &module.constraints {
        write_constraint(&mut w, constraint);
    }
    w.u64(module.functions.len() as u64);
    for function in &module.functions {
        write_function(&mut w, function);
    }
    w.finish()
}

/// SHA-256 hash of the canonical KSIR bytes.
pub fn ksir_hash(module: &KsirModule) -> [u8; 32] {
    let digest = Sha256::digest(canonical_bytes(module));
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Lower-case hexadecimal representation of [`ksir_hash`].
pub fn ksir_hash_hex(module: &KsirModule) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(64);
    for byte in ksir_hash(module) {
        text.push(HEX[(byte >> 4) as usize] as char);
        text.push(HEX[(byte & 0x0f) as usize] as char);
    }
    text
}

/// Convenience constructors used by semantic construction passes.
pub fn relation_id(index: usize) -> RelationId {
    RelationId(format!("rel.{index}"))
}

/// Convenience constructor for constraint ids.
pub fn constraint_id(index: usize) -> ConstraintId {
    ConstraintId(format!("constraint.{index}"))
}

/// Convenience constructor for node ids.
pub fn node_id(name: &str) -> NodeId {
    NodeId(name.to_string())
}

/// Convenience constructor for semantic type ids.
pub fn semantic_type_id(name: &str) -> SemanticTypeId {
    SemanticTypeId(name.to_string())
}
