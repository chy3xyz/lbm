//! Typed TLV codec mapping BSIR <-> section bodies.
//!
//! Tag tables are fixed by the 0.1 specification (see `docs/specification/BINARY-0.1.md`).
//! Decoding is strict: unknown tags, duplicate single-valued fields, unknown
//! effect bits and truncated payloads are all rejected. Encoding always emits
//! tags in ascending order, with repeated fields kept in list order, which makes
//! the output canonical by construction.

use lbm_binary::{Tlv, parse_tlv_list, read_u16, read_u32, read_u64, write_tlv};
use lbm_core::{BlockId, EffectSet, FunctionId, Hash256, OpcodeId, TrapCode, TypeId, ValueId};
use lbm_ir::{
    BasicBlock, BlockArgument, CapabilityGrant, CapabilityTable, EffectTable, Function,
    FunctionSignature, Immediate, Instruction, IntentContract, ModuleId, ResourceBudget,
    Terminator,
};
use lbm_types::{TypeDefinition, TypeKind, TypeTable};

use crate::{CanonicalError, CodecLimits};

fn invalid(section: &str, message: impl Into<String>) -> CanonicalError {
    CanonicalError::InvalidEncoding {
        section: section.to_string(),
        message: message.into(),
    }
}

// ---------------------------------------------------------------------------
// Codec context
// ---------------------------------------------------------------------------

pub struct CodecCtx {
    limits: CodecLimits,
    count: u64,
}

impl CodecCtx {
    pub fn new(limits: CodecLimits) -> Self {
        Self { limits, count: 0 }
    }

    fn sub(&mut self, value: &[u8], depth: u32, section: &str) -> Result<Vec<Tlv>, CanonicalError> {
        if depth > self.limits.max_tlv_depth {
            return Err(invalid(section, "nested TLV depth exceeds limit"));
        }
        parse_tlv_list(value, self.limits.max_tlv_count, &mut self.count)
            .map_err(|error| invalid(section, format!("malformed TLV: {error}")))
    }
}

// ---------------------------------------------------------------------------
// Shared accessors
// ---------------------------------------------------------------------------

fn ensure_known(tlvs: &[Tlv], known: &[u16], section: &str) -> Result<(), CanonicalError> {
    for tlv in tlvs {
        if !known.contains(&tlv.tag) {
            return Err(invalid(
                section,
                format!(
                    "unknown TLV tag 0x{:04x} (critical={})",
                    tlv.tag,
                    tlv.is_critical()
                ),
            ));
        }
    }
    Ok(())
}

fn find_single<'a>(
    tlvs: &'a [Tlv],
    tag: u16,
    section: &str,
    field: &str,
) -> Result<Option<&'a Tlv>, CanonicalError> {
    let mut found = None;
    for tlv in tlvs.iter().filter(|tlv| tlv.tag == tag) {
        if found.is_some() {
            return Err(invalid(section, format!("duplicate field {field}")));
        }
        found = Some(tlv);
    }
    Ok(found)
}

fn require_single<'a>(
    tlvs: &'a [Tlv],
    tag: u16,
    section: &str,
    field: &str,
) -> Result<&'a Tlv, CanonicalError> {
    find_single(tlvs, tag, section, field)?
        .ok_or_else(|| invalid(section, format!("missing required field {field}")))
}

fn collect(tlvs: &[Tlv], tag: u16) -> Vec<&Tlv> {
    tlvs.iter().filter(|tlv| tlv.tag == tag).collect()
}

fn utf8(value: &[u8], section: &str, field: &str) -> Result<String, CanonicalError> {
    std::str::from_utf8(value)
        .map(|text| text.to_string())
        .map_err(|_| invalid(section, format!("field {field} is not valid UTF-8")))
}

fn expect_len(bytes: &[u8], len: usize, section: &str, field: &str) -> Result<(), CanonicalError> {
    if bytes.len() != len {
        return Err(invalid(
            section,
            format!("field {field} expects {len} bytes, got {}", bytes.len()),
        ));
    }
    Ok(())
}

fn as_u32(bytes: &[u8], section: &str, field: &str) -> Result<u32, CanonicalError> {
    expect_len(bytes, 4, section, field)?;
    read_u32(bytes, 0).ok_or_else(|| invalid(section, format!("field {field} truncated")))
}

fn as_u64(bytes: &[u8], section: &str, field: &str) -> Result<u64, CanonicalError> {
    expect_len(bytes, 8, section, field)?;
    read_u64(bytes, 0).ok_or_else(|| invalid(section, format!("field {field} truncated")))
}

fn write_str(out: &mut Vec<u8>, tag: u16, value: &str) -> Result<(), CanonicalError> {
    write_tlv(out, tag, 0, value.as_bytes()).map_err(CanonicalError::from)
}

fn write_bytes(out: &mut Vec<u8>, tag: u16, value: &[u8]) -> Result<(), CanonicalError> {
    write_tlv(out, tag, 0, value).map_err(CanonicalError::from)
}

// ---------------------------------------------------------------------------
// INTENT section
// ---------------------------------------------------------------------------

const INTENT_ID: u16 = 0x0001;
const INTENT_GOAL: u16 = 0x0002;
const INTENT_INPUT_CONTRACT: u16 = 0x0003;
const INTENT_OUTPUT_CONTRACT: u16 = 0x0004;
const INTENT_POLICY_HASH: u16 = 0x0005;
const INTENT_MODULE_ID: u16 = 0x0006;
const INTENT_TAGS: [u16; 6] = [
    INTENT_ID,
    INTENT_GOAL,
    INTENT_INPUT_CONTRACT,
    INTENT_OUTPUT_CONTRACT,
    INTENT_POLICY_HASH,
    INTENT_MODULE_ID,
];

/// Encode the INTENT section. The logical module identity is carried here (tag
/// 0x0006) because the 64-byte binary header has no room for a variable-length
/// string and the section list of 0.1 has no separate MODULE_ID section.
pub fn encode_intent(
    intent: &IntentContract,
    module_id: &ModuleId,
) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    write_str(&mut out, INTENT_ID, &intent.intent_id)?;
    write_str(&mut out, INTENT_GOAL, &intent.goal)?;
    write_str(&mut out, INTENT_INPUT_CONTRACT, &intent.input_contract)?;
    write_str(&mut out, INTENT_OUTPUT_CONTRACT, &intent.output_contract)?;
    if let Some(hash) = &intent.policy_hash {
        write_bytes(&mut out, INTENT_POLICY_HASH, hash.as_bytes())?;
    }
    write_str(&mut out, INTENT_MODULE_ID, &module_id.0)?;
    Ok(out)
}

pub fn decode_intent(
    tlvs: &[Tlv],
    section: &str,
) -> Result<(IntentContract, ModuleId), CanonicalError> {
    ensure_known(tlvs, &INTENT_TAGS, section)?;
    let intent_id = utf8(
        &require_single(tlvs, INTENT_ID, section, "intent_id")?.value,
        section,
        "intent_id",
    )?;
    let goal = utf8(
        &require_single(tlvs, INTENT_GOAL, section, "goal")?.value,
        section,
        "goal",
    )?;
    let input_contract = utf8(
        &require_single(tlvs, INTENT_INPUT_CONTRACT, section, "input_contract")?.value,
        section,
        "input_contract",
    )?;
    let output_contract = utf8(
        &require_single(tlvs, INTENT_OUTPUT_CONTRACT, section, "output_contract")?.value,
        section,
        "output_contract",
    )?;
    let policy_hash = match find_single(tlvs, INTENT_POLICY_HASH, section, "policy_hash")? {
        Some(tlv) => {
            expect_len(&tlv.value, 32, section, "policy_hash")?;
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&tlv.value);
            Some(Hash256::from_bytes(bytes))
        }
        None => None,
    };
    let module_id = ModuleId(utf8(
        &require_single(tlvs, INTENT_MODULE_ID, section, "module_id")?.value,
        section,
        "module_id",
    )?);
    Ok((
        IntentContract {
            intent_id,
            goal,
            input_contract,
            output_contract,
            policy_hash,
        },
        module_id,
    ))
}

// ---------------------------------------------------------------------------
// TYPE section
// ---------------------------------------------------------------------------

const TYPE_ENTRY: u16 = 0x0001;
const TYPE_KIND: u16 = 0x0001;
const TYPE_SEMANTIC_TAG: u16 = 0x0002;
const TYPE_UNIT: u16 = 0x0003;
const TYPE_INVARIANT: u16 = 0x0004;
const TYPE_DEF_TAGS: [u16; 4] = [TYPE_KIND, TYPE_SEMANTIC_TAG, TYPE_UNIT, TYPE_INVARIANT];

fn encode_kind(kind: &TypeKind) -> Vec<u8> {
    let mut out = Vec::new();
    match kind {
        TypeKind::Unit => out.push(0),
        TypeKind::Bool => out.push(1),
        TypeKind::U8 => out.push(2),
        TypeKind::U16 => out.push(3),
        TypeKind::U32 => out.push(4),
        TypeKind::U64 => out.push(5),
        TypeKind::I8 => out.push(6),
        TypeKind::I16 => out.push(7),
        TypeKind::I32 => out.push(8),
        TypeKind::I64 => out.push(9),
        TypeKind::F32 => out.push(10),
        TypeKind::F64 => out.push(11),
        TypeKind::Bytes { max_len } => {
            out.push(12);
            out.extend_from_slice(&max_len.unwrap_or(u32::MAX).to_le_bytes());
        }
        TypeKind::String { max_len } => {
            out.push(13);
            out.extend_from_slice(&max_len.unwrap_or(u32::MAX).to_le_bytes());
        }
        TypeKind::Array { element, max_len } => {
            out.push(14);
            out.extend_from_slice(&element.raw().to_le_bytes());
            out.extend_from_slice(&max_len.unwrap_or(u32::MAX).to_le_bytes());
        }
        TypeKind::Tuple { fields } => {
            out.push(15);
            out.extend_from_slice(&(fields.len() as u32).to_le_bytes());
            for field in fields {
                out.extend_from_slice(&field.raw().to_le_bytes());
            }
        }
        TypeKind::Option { inner } => {
            out.push(16);
            out.extend_from_slice(&inner.raw().to_le_bytes());
        }
        TypeKind::Result { ok, err } => {
            out.push(17);
            out.extend_from_slice(&ok.raw().to_le_bytes());
            out.extend_from_slice(&err.raw().to_le_bytes());
        }
        TypeKind::Hash256 => out.push(18),
    }
    out
}

fn opt_u32(value: u32) -> Option<u32> {
    if value == u32::MAX { None } else { Some(value) }
}

fn decode_kind(bytes: &[u8], section: &str) -> Result<TypeKind, CanonicalError> {
    let Some((&disc, rest)) = bytes.split_first() else {
        return Err(invalid(section, "empty type kind"));
    };
    let kind = match disc {
        0 => TypeKind::Unit,
        1 => TypeKind::Bool,
        2 => TypeKind::U8,
        3 => TypeKind::U16,
        4 => TypeKind::U32,
        5 => TypeKind::U64,
        6 => TypeKind::I8,
        7 => TypeKind::I16,
        8 => TypeKind::I32,
        9 => TypeKind::I64,
        10 => TypeKind::F32,
        11 => TypeKind::F64,
        12 => {
            expect_len(rest, 4, section, "bytes.max_len")?;
            return Ok(TypeKind::Bytes {
                max_len: opt_u32(as_u32(rest, section, "bytes.max_len")?),
            });
        }
        13 => {
            expect_len(rest, 4, section, "string.max_len")?;
            return Ok(TypeKind::String {
                max_len: opt_u32(as_u32(rest, section, "string.max_len")?),
            });
        }
        14 => {
            expect_len(rest, 8, section, "array")?;
            let element = TypeId(as_u32(&rest[0..4], section, "array.element")?);
            let max_len = opt_u32(as_u32(&rest[4..8], section, "array.max_len")?);
            return Ok(TypeKind::Array { element, max_len });
        }
        15 => {
            let count = as_u32(rest.get(0..4).unwrap_or(&[]), section, "tuple.count")? as usize;
            let needed = 4usize
                .checked_add(
                    count
                        .checked_mul(4)
                        .ok_or_else(|| invalid(section, "tuple overflow"))?,
                )
                .ok_or_else(|| invalid(section, "tuple overflow"))?;
            if rest.len() != needed {
                return Err(invalid(section, "tuple payload length mismatch"));
            }
            let mut fields = Vec::with_capacity(count);
            for index in 0..count {
                let start = 4 + index * 4;
                fields.push(TypeId(as_u32(
                    &rest[start..start + 4],
                    section,
                    "tuple.field",
                )?));
            }
            return Ok(TypeKind::Tuple { fields });
        }
        16 => {
            expect_len(rest, 4, section, "option.inner")?;
            return Ok(TypeKind::Option {
                inner: TypeId(as_u32(rest, section, "option.inner")?),
            });
        }
        17 => {
            expect_len(rest, 8, section, "result")?;
            return Ok(TypeKind::Result {
                ok: TypeId(as_u32(&rest[0..4], section, "result.ok")?),
                err: TypeId(as_u32(&rest[4..8], section, "result.err")?),
            });
        }
        18 => TypeKind::Hash256,
        other => {
            return Err(invalid(
                section,
                format!("unknown type kind discriminant {other}"),
            ));
        }
    };
    if !rest.is_empty() {
        return Err(invalid(section, "unexpected trailing bytes in type kind"));
    }
    Ok(kind)
}

fn encode_type_definition(definition: &TypeDefinition) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    write_bytes(&mut out, TYPE_KIND, &encode_kind(&definition.kind))?;
    if let Some(tag) = &definition.semantic_tag {
        write_str(&mut out, TYPE_SEMANTIC_TAG, tag)?;
    }
    if let Some(unit) = &definition.unit {
        write_str(&mut out, TYPE_UNIT, unit)?;
    }
    for invariant in &definition.invariants {
        write_str(&mut out, TYPE_INVARIANT, invariant)?;
    }
    Ok(out)
}

pub fn encode_types(types: &TypeTable) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    for (_, definition) in types.iter() {
        let body = encode_type_definition(definition)?;
        write_tlv(&mut out, TYPE_ENTRY, 0, &body).map_err(CanonicalError::from)?;
    }
    Ok(out)
}

pub fn decode_types(
    tlvs: &[Tlv],
    ctx: &mut CodecCtx,
    section: &str,
) -> Result<TypeTable, CanonicalError> {
    ensure_known(tlvs, &[TYPE_ENTRY], section)?;
    let mut table = TypeTable::new();
    for entry in collect(tlvs, TYPE_ENTRY) {
        let fields = ctx.sub(&entry.value, 2, section)?;
        ensure_known(&fields, &TYPE_DEF_TAGS, section)?;
        let kind = decode_kind(
            &require_single(&fields, TYPE_KIND, section, "type.kind")?.value,
            section,
        )?;
        let semantic_tag = find_single(&fields, TYPE_SEMANTIC_TAG, section, "semantic_tag")?
            .map(|tlv| utf8(&tlv.value, section, "semantic_tag"))
            .transpose()?;
        let unit = find_single(&fields, TYPE_UNIT, section, "unit")?
            .map(|tlv| utf8(&tlv.value, section, "unit"))
            .transpose()?;
        let mut invariants = Vec::new();
        for tlv in collect(&fields, TYPE_INVARIANT) {
            invariants.push(utf8(&tlv.value, section, "invariant")?);
        }
        table.push(TypeDefinition {
            kind,
            semantic_tag,
            unit,
            invariants,
        });
    }
    Ok(table)
}

// ---------------------------------------------------------------------------
// GRAPH section
// ---------------------------------------------------------------------------

const GRAPH_FUNCTION: u16 = 0x0001;
const GRAPH_RESOURCE: u16 = 0x0002;
const FN_ID: u16 = 0x0001;
const FN_NAME: u16 = 0x0002;
const FN_PARAM: u16 = 0x0003;
const FN_RETURN: u16 = 0x0004;
const FN_EFFECTS: u16 = 0x0005;
const FN_ENTRY: u16 = 0x0006;
const FN_BLOCK: u16 = 0x0007;
const FN_TAGS: [u16; 7] = [
    FN_ID, FN_NAME, FN_PARAM, FN_RETURN, FN_EFFECTS, FN_ENTRY, FN_BLOCK,
];

const BLOCK_ID: u16 = 0x0001;
const BLOCK_ARG: u16 = 0x0002;
const BLOCK_INSTRUCTION: u16 = 0x0003;
const BLOCK_TERMINATOR: u16 = 0x0004;
const BLOCK_TAGS: [u16; 4] = [BLOCK_ID, BLOCK_ARG, BLOCK_INSTRUCTION, BLOCK_TERMINATOR];

const INSTR_RESULT: u16 = 0x0001;
const INSTR_OPCODE: u16 = 0x0002;
const INSTR_OPERAND: u16 = 0x0003;
const INSTR_IMMEDIATE: u16 = 0x0004;
const INSTR_TAGS: [u16; 4] = [INSTR_RESULT, INSTR_OPCODE, INSTR_OPERAND, INSTR_IMMEDIATE];

const TERM_CODE: u16 = 0x0001;
const TERM_BRANCH_TARGET: u16 = 0x0002;
const TERM_BRANCH_ARG: u16 = 0x0003;
const TERM_COND: u16 = 0x0002;
const TERM_THEN_BLOCK: u16 = 0x0003;
const TERM_THEN_ARG: u16 = 0x0004;
const TERM_ELSE_BLOCK: u16 = 0x0005;
const TERM_ELSE_ARG: u16 = 0x0006;
const TERM_RETURN_VALUE: u16 = 0x0002;
const TERM_TRAP_CODE: u16 = 0x0002;

const TERM_KIND_BRANCH: u8 = 1;
const TERM_KIND_COND_BRANCH: u8 = 2;
const TERM_KIND_RETURN: u8 = 3;
const TERM_KIND_TRAP: u8 = 4;

const IMM_NONE: u8 = 0;
const IMM_U64: u8 = 1;
const IMM_BYTES: u8 = 2;
const IMM_CAPABILITY_REF: u8 = 3;

fn encode_immediate(immediate: &Immediate) -> Vec<u8> {
    let mut out = Vec::new();
    match immediate {
        Immediate::None => out.push(IMM_NONE),
        Immediate::U64(value) => {
            out.push(IMM_U64);
            out.extend_from_slice(&value.to_le_bytes());
        }
        Immediate::Bytes(value) => {
            out.push(IMM_BYTES);
            out.extend_from_slice(value);
        }
        Immediate::CapabilityRef(index) => {
            out.push(IMM_CAPABILITY_REF);
            out.extend_from_slice(&index.to_le_bytes());
        }
    }
    out
}

fn decode_immediate(bytes: &[u8], section: &str) -> Result<Immediate, CanonicalError> {
    let Some((&kind, rest)) = bytes.split_first() else {
        return Err(invalid(section, "empty immediate"));
    };
    match kind {
        IMM_NONE => {
            if !rest.is_empty() {
                return Err(invalid(section, "IMM_NONE must have no payload"));
            }
            Ok(Immediate::None)
        }
        IMM_U64 => {
            expect_len(rest, 8, section, "immediate.u64")?;
            Ok(Immediate::U64(as_u64(rest, section, "immediate.u64")?))
        }
        IMM_BYTES => Ok(Immediate::Bytes(rest.to_vec())),
        IMM_CAPABILITY_REF => {
            expect_len(rest, 4, section, "immediate.capability_ref")?;
            Ok(Immediate::CapabilityRef(as_u32(
                rest,
                section,
                "immediate.capability_ref",
            )?))
        }
        other => Err(invalid(section, format!("unknown immediate kind {other}"))),
    }
}

fn encode_instruction(instruction: &Instruction) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    if let Some(result) = instruction.result {
        write_bytes(&mut out, INSTR_RESULT, &result.raw().to_le_bytes())?;
    }
    write_bytes(
        &mut out,
        INSTR_OPCODE,
        &instruction.opcode.raw().to_le_bytes(),
    )?;
    for operand in &instruction.operands {
        write_bytes(&mut out, INSTR_OPERAND, &operand.raw().to_le_bytes())?;
    }
    if !matches!(instruction.immediate, Immediate::None) {
        write_bytes(
            &mut out,
            INSTR_IMMEDIATE,
            &encode_immediate(&instruction.immediate),
        )?;
    }
    Ok(out)
}

fn decode_instruction(
    tlvs: &[Tlv],
    ctx: &mut CodecCtx,
    section: &str,
) -> Result<Instruction, CanonicalError> {
    ensure_known(tlvs, &INSTR_TAGS, section)?;
    let result = find_single(tlvs, INSTR_RESULT, section, "result")?
        .map(|tlv| as_u32(&tlv.value, section, "result").map(ValueId))
        .transpose()?;
    let opcode_bytes = &require_single(tlvs, INSTR_OPCODE, section, "opcode")?.value;
    expect_len(opcode_bytes, 2, section, "opcode")?;
    let opcode = OpcodeId(read_u16(opcode_bytes, 0).ok_or_else(|| invalid(section, "opcode"))?);
    let mut operands = Vec::new();
    for tlv in collect(tlvs, INSTR_OPERAND) {
        operands.push(ValueId(as_u32(&tlv.value, section, "operand")?));
    }
    let immediate = match find_single(tlvs, INSTR_IMMEDIATE, section, "immediate")? {
        Some(tlv) => decode_immediate(&tlv.value, section)?,
        None => Immediate::None,
    };
    // Touch ctx so nested depth/count checks remain wired into instruction decode.
    let _ = ctx;
    Ok(Instruction {
        result,
        opcode,
        operands,
        immediate,
    })
}

fn encode_terminator(terminator: &Terminator) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    match terminator {
        Terminator::Branch { target, args } => {
            write_bytes(&mut out, TERM_CODE, &[TERM_KIND_BRANCH])?;
            write_bytes(&mut out, TERM_BRANCH_TARGET, &target.raw().to_le_bytes())?;
            for arg in args {
                write_bytes(&mut out, TERM_BRANCH_ARG, &arg.raw().to_le_bytes())?;
            }
        }
        Terminator::CondBranch {
            condition,
            then_block,
            then_args,
            else_block,
            else_args,
        } => {
            write_bytes(&mut out, TERM_CODE, &[TERM_KIND_COND_BRANCH])?;
            write_bytes(&mut out, TERM_COND, &condition.raw().to_le_bytes())?;
            write_bytes(&mut out, TERM_THEN_BLOCK, &then_block.raw().to_le_bytes())?;
            for arg in then_args {
                write_bytes(&mut out, TERM_THEN_ARG, &arg.raw().to_le_bytes())?;
            }
            write_bytes(&mut out, TERM_ELSE_BLOCK, &else_block.raw().to_le_bytes())?;
            for arg in else_args {
                write_bytes(&mut out, TERM_ELSE_ARG, &arg.raw().to_le_bytes())?;
            }
        }
        Terminator::Return { values } => {
            write_bytes(&mut out, TERM_CODE, &[TERM_KIND_RETURN])?;
            for value in values {
                write_bytes(&mut out, TERM_RETURN_VALUE, &value.raw().to_le_bytes())?;
            }
        }
        Terminator::Trap { code } => {
            write_bytes(&mut out, TERM_CODE, &[TERM_KIND_TRAP])?;
            write_bytes(&mut out, TERM_TRAP_CODE, &code.raw().to_le_bytes())?;
        }
    }
    Ok(out)
}

fn decode_terminator(
    tlvs: &[Tlv],
    ctx: &mut CodecCtx,
    section: &str,
) -> Result<Terminator, CanonicalError> {
    let code_tlv = require_single(tlvs, TERM_CODE, section, "terminator.code")?;
    expect_len(&code_tlv.value, 1, section, "terminator.code")?;
    let code = code_tlv.value[0];
    let _ = ctx;
    match code {
        TERM_KIND_BRANCH => {
            ensure_known(
                tlvs,
                &[TERM_CODE, TERM_BRANCH_TARGET, TERM_BRANCH_ARG],
                section,
            )?;
            let target = BlockId(as_u32(
                &require_single(tlvs, TERM_BRANCH_TARGET, section, "branch.target")?.value,
                section,
                "branch.target",
            )?);
            let mut args = Vec::new();
            for tlv in collect(tlvs, TERM_BRANCH_ARG) {
                args.push(ValueId(as_u32(&tlv.value, section, "branch.arg")?));
            }
            Ok(Terminator::Branch { target, args })
        }
        TERM_KIND_COND_BRANCH => {
            ensure_known(
                tlvs,
                &[
                    TERM_CODE,
                    TERM_COND,
                    TERM_THEN_BLOCK,
                    TERM_THEN_ARG,
                    TERM_ELSE_BLOCK,
                    TERM_ELSE_ARG,
                ],
                section,
            )?;
            let condition = ValueId(as_u32(
                &require_single(tlvs, TERM_COND, section, "cond.condition")?.value,
                section,
                "cond.condition",
            )?);
            let then_block = BlockId(as_u32(
                &require_single(tlvs, TERM_THEN_BLOCK, section, "cond.then_block")?.value,
                section,
                "cond.then_block",
            )?);
            let else_block = BlockId(as_u32(
                &require_single(tlvs, TERM_ELSE_BLOCK, section, "cond.else_block")?.value,
                section,
                "cond.else_block",
            )?);
            let mut then_args = Vec::new();
            for tlv in collect(tlvs, TERM_THEN_ARG) {
                then_args.push(ValueId(as_u32(&tlv.value, section, "cond.then_arg")?));
            }
            let mut else_args = Vec::new();
            for tlv in collect(tlvs, TERM_ELSE_ARG) {
                else_args.push(ValueId(as_u32(&tlv.value, section, "cond.else_arg")?));
            }
            Ok(Terminator::CondBranch {
                condition,
                then_block,
                then_args,
                else_block,
                else_args,
            })
        }
        TERM_KIND_RETURN => {
            ensure_known(tlvs, &[TERM_CODE, TERM_RETURN_VALUE], section)?;
            let mut values = Vec::new();
            for tlv in collect(tlvs, TERM_RETURN_VALUE) {
                values.push(ValueId(as_u32(&tlv.value, section, "return.value")?));
            }
            Ok(Terminator::Return { values })
        }
        TERM_KIND_TRAP => {
            ensure_known(tlvs, &[TERM_CODE, TERM_TRAP_CODE], section)?;
            let code = TrapCode(as_u32(
                &require_single(tlvs, TERM_TRAP_CODE, section, "trap.code")?.value,
                section,
                "trap.code",
            )?);
            Ok(Terminator::Trap { code })
        }
        other => Err(invalid(section, format!("unknown terminator kind {other}"))),
    }
}

fn encode_block(block: &BasicBlock) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    write_bytes(&mut out, BLOCK_ID, &block.id.raw().to_le_bytes())?;
    for argument in &block.arguments {
        let mut payload = Vec::with_capacity(8);
        payload.extend_from_slice(&argument.value.raw().to_le_bytes());
        payload.extend_from_slice(&argument.ty.raw().to_le_bytes());
        write_bytes(&mut out, BLOCK_ARG, &payload)?;
    }
    for instruction in &block.instructions {
        write_tlv(
            &mut out,
            BLOCK_INSTRUCTION,
            0,
            &encode_instruction(instruction)?,
        )
        .map_err(CanonicalError::from)?;
    }
    write_tlv(
        &mut out,
        BLOCK_TERMINATOR,
        0,
        &encode_terminator(&block.terminator)?,
    )
    .map_err(CanonicalError::from)?;
    Ok(out)
}

fn decode_block(
    tlvs: &[Tlv],
    ctx: &mut CodecCtx,
    section: &str,
) -> Result<BasicBlock, CanonicalError> {
    ensure_known(tlvs, &BLOCK_TAGS, section)?;
    let id = BlockId(as_u32(
        &require_single(tlvs, BLOCK_ID, section, "block.id")?.value,
        section,
        "block.id",
    )?);
    let mut arguments = Vec::new();
    for tlv in collect(tlvs, BLOCK_ARG) {
        expect_len(&tlv.value, 8, section, "block.argument")?;
        arguments.push(BlockArgument {
            value: ValueId(as_u32(&tlv.value[0..4], section, "block.arg.value")?),
            ty: TypeId(as_u32(&tlv.value[4..8], section, "block.arg.type")?),
        });
    }
    let mut instructions = Vec::new();
    for tlv in collect(tlvs, BLOCK_INSTRUCTION) {
        let fields = ctx.sub(&tlv.value, 3, section)?;
        instructions.push(decode_instruction(&fields, ctx, section)?);
    }
    let terminator_fields = ctx.sub(
        &require_single(tlvs, BLOCK_TERMINATOR, section, "block.terminator")?.value,
        3,
        section,
    )?;
    let terminator = decode_terminator(&terminator_fields, ctx, section)?;
    Ok(BasicBlock {
        id,
        arguments,
        instructions,
        terminator,
    })
}

fn encode_function(function: &Function) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    write_bytes(&mut out, FN_ID, &function.id.raw().to_le_bytes())?;
    write_str(&mut out, FN_NAME, &function.name_id)?;
    for param in &function.signature.params {
        write_bytes(&mut out, FN_PARAM, &param.raw().to_le_bytes())?;
    }
    for ret in &function.signature.returns {
        write_bytes(&mut out, FN_RETURN, &ret.raw().to_le_bytes())?;
    }
    write_bytes(
        &mut out,
        FN_EFFECTS,
        &function.signature.effects.bits().to_le_bytes(),
    )?;
    write_bytes(&mut out, FN_ENTRY, &function.entry.raw().to_le_bytes())?;
    for block in &function.blocks {
        write_tlv(&mut out, FN_BLOCK, 0, &encode_block(block)?).map_err(CanonicalError::from)?;
    }
    Ok(out)
}

fn decode_function(
    tlvs: &[Tlv],
    ctx: &mut CodecCtx,
    section: &str,
) -> Result<Function, CanonicalError> {
    ensure_known(tlvs, &FN_TAGS, section)?;
    let id = FunctionId(as_u32(
        &require_single(tlvs, FN_ID, section, "function.id")?.value,
        section,
        "function.id",
    )?);
    let name_id = utf8(
        &require_single(tlvs, FN_NAME, section, "function.name")?.value,
        section,
        "function.name",
    )?;
    let mut params = Vec::new();
    for tlv in collect(tlvs, FN_PARAM) {
        params.push(TypeId(as_u32(&tlv.value, section, "function.param")?));
    }
    let mut returns = Vec::new();
    for tlv in collect(tlvs, FN_RETURN) {
        returns.push(TypeId(as_u32(&tlv.value, section, "function.return")?));
    }
    let effect_bits = as_u64(
        &require_single(tlvs, FN_EFFECTS, section, "function.effects")?.value,
        section,
        "function.effects",
    )?;
    let effects = EffectSet::from_bits(effect_bits)
        .ok_or_else(|| invalid(section, "function declares unknown effect bits"))?;
    let entry = BlockId(as_u32(
        &require_single(tlvs, FN_ENTRY, section, "function.entry")?.value,
        section,
        "function.entry",
    )?);
    let mut blocks = Vec::new();
    for tlv in collect(tlvs, FN_BLOCK) {
        let fields = ctx.sub(&tlv.value, 2, section)?;
        blocks.push(decode_block(&fields, ctx, section)?);
    }
    Ok(Function {
        id,
        name_id,
        signature: FunctionSignature {
            params,
            returns,
            effects,
        },
        entry,
        blocks,
    })
}

pub fn encode_graph(
    functions: &[Function],
    resources: &ResourceBudget,
) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    for function in functions {
        write_tlv(&mut out, GRAPH_FUNCTION, 0, &encode_function(function)?)
            .map_err(CanonicalError::from)?;
    }
    write_bytes(&mut out, GRAPH_RESOURCE, &encode_resources(resources))?;
    Ok(out)
}

pub fn decode_graph(
    tlvs: &[Tlv],
    ctx: &mut CodecCtx,
    section: &str,
) -> Result<(Vec<Function>, ResourceBudget), CanonicalError> {
    ensure_known(tlvs, &[GRAPH_FUNCTION, GRAPH_RESOURCE], section)?;
    let mut functions = Vec::new();
    for tlv in collect(tlvs, GRAPH_FUNCTION) {
        let fields = ctx.sub(&tlv.value, 1, section)?;
        functions.push(decode_function(&fields, ctx, section)?);
    }
    let resources = match find_single(tlvs, GRAPH_RESOURCE, section, "graph.resources")? {
        Some(tlv) => decode_resources(&tlv.value, section)?,
        None => ResourceBudget::default(),
    };
    Ok((functions, resources))
}

// ---------------------------------------------------------------------------
// EFFECT section
// ---------------------------------------------------------------------------

const EFFECT_DECLARED: u16 = 0x0001;

pub fn encode_effect(effects: &EffectTable) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    write_bytes(
        &mut out,
        EFFECT_DECLARED,
        &effects.declared.bits().to_le_bytes(),
    )?;
    Ok(out)
}

pub fn decode_effect(tlvs: &[Tlv], section: &str) -> Result<EffectTable, CanonicalError> {
    ensure_known(tlvs, &[EFFECT_DECLARED], section)?;
    let bits = as_u64(
        &require_single(tlvs, EFFECT_DECLARED, section, "effect.declared")?.value,
        section,
        "effect.declared",
    )?;
    let declared = EffectSet::from_bits(bits)
        .ok_or_else(|| invalid(section, "module declares unknown effect bits"))?;
    Ok(EffectTable { declared })
}

// ---------------------------------------------------------------------------
// CAP section
// ---------------------------------------------------------------------------

const CAP_GRANT: u16 = 0x0001;
const CAP_ID: u16 = 0x0001;
const CAP_RESOURCE: u16 = 0x0002;
const CAP_OPERATION: u16 = 0x0003;
const CAP_SCOPE: u16 = 0x0004;
const CAP_QUOTA: u16 = 0x0005;
const CAP_EXPIRY: u16 = 0x0006;
const CAP_DELEGATION: u16 = 0x0007;
const CAP_REVOCATION: u16 = 0x0008;
const CAP_TAGS: [u16; 8] = [
    CAP_ID,
    CAP_RESOURCE,
    CAP_OPERATION,
    CAP_SCOPE,
    CAP_QUOTA,
    CAP_EXPIRY,
    CAP_DELEGATION,
    CAP_REVOCATION,
];

fn encode_grant(grant: &CapabilityGrant) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    write_str(&mut out, CAP_ID, &grant.capability_id)?;
    write_str(&mut out, CAP_RESOURCE, &grant.resource_id)?;
    write_str(&mut out, CAP_OPERATION, &grant.operation)?;
    write_str(&mut out, CAP_SCOPE, &grant.scope)?;
    write_bytes(&mut out, CAP_QUOTA, &grant.quota.to_le_bytes())?;
    write_bytes(&mut out, CAP_EXPIRY, &grant.expiry.to_le_bytes())?;
    write_bytes(&mut out, CAP_DELEGATION, &[grant.delegation_policy])?;
    write_str(&mut out, CAP_REVOCATION, &grant.revocation_id)?;
    Ok(out)
}

fn decode_grant(tlvs: &[Tlv], section: &str) -> Result<CapabilityGrant, CanonicalError> {
    ensure_known(tlvs, &CAP_TAGS, section)?;
    let delegation = require_single(tlvs, CAP_DELEGATION, section, "cap.delegation_policy")?;
    expect_len(&delegation.value, 1, section, "cap.delegation_policy")?;
    Ok(CapabilityGrant {
        capability_id: utf8(
            &require_single(tlvs, CAP_ID, section, "cap.id")?.value,
            section,
            "cap.id",
        )?,
        resource_id: utf8(
            &require_single(tlvs, CAP_RESOURCE, section, "cap.resource")?.value,
            section,
            "cap.resource",
        )?,
        operation: utf8(
            &require_single(tlvs, CAP_OPERATION, section, "cap.operation")?.value,
            section,
            "cap.operation",
        )?,
        scope: utf8(
            &require_single(tlvs, CAP_SCOPE, section, "cap.scope")?.value,
            section,
            "cap.scope",
        )?,
        quota: as_u64(
            &require_single(tlvs, CAP_QUOTA, section, "cap.quota")?.value,
            section,
            "cap.quota",
        )?,
        expiry: as_u64(
            &require_single(tlvs, CAP_EXPIRY, section, "cap.expiry")?.value,
            section,
            "cap.expiry",
        )?,
        delegation_policy: delegation.value[0],
        revocation_id: utf8(
            &require_single(tlvs, CAP_REVOCATION, section, "cap.revocation")?.value,
            section,
            "cap.revocation",
        )?,
    })
}

pub fn encode_capabilities(capabilities: &CapabilityTable) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    for grant in &capabilities.entries {
        write_tlv(&mut out, CAP_GRANT, 0, &encode_grant(grant)?).map_err(CanonicalError::from)?;
    }
    Ok(out)
}

pub fn decode_capabilities(
    tlvs: &[Tlv],
    ctx: &mut CodecCtx,
    section: &str,
) -> Result<CapabilityTable, CanonicalError> {
    ensure_known(tlvs, &[CAP_GRANT], section)?;
    let mut entries = Vec::new();
    for tlv in collect(tlvs, CAP_GRANT) {
        let fields = ctx.sub(&tlv.value, 2, section)?;
        entries.push(decode_grant(&fields, section)?);
    }
    Ok(CapabilityTable { entries })
}

// ---------------------------------------------------------------------------
// Opaque/extra sections (DATA, EVIDENCE, VIEW)
// ---------------------------------------------------------------------------

/// Canonical body for a section that is carried as raw TLVs: sorted by tag with
/// a stable sort so repeated fields keep their original order.
pub fn encode_raw_tlvs(tlvs: &[Tlv]) -> Result<Vec<u8>, CanonicalError> {
    let mut sorted: Vec<&Tlv> = tlvs.iter().collect();
    sorted.sort_by_key(|tlv| tlv.tag);
    let mut out = Vec::new();
    for tlv in sorted {
        write_tlv(&mut out, tlv.tag, tlv.flags, &tlv.value).map_err(CanonicalError::from)?;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Resource budget and header helpers
// ---------------------------------------------------------------------------

pub fn encode_resources(resources: &ResourceBudget) -> Vec<u8> {
    let mut out = Vec::with_capacity(44);
    out.extend_from_slice(&resources.fuel_limit.to_le_bytes());
    out.extend_from_slice(&resources.memory_limit.to_le_bytes());
    out.extend_from_slice(&resources.timeout_ms.to_le_bytes());
    out.extend_from_slice(&resources.input_limit.to_le_bytes());
    out.extend_from_slice(&resources.output_limit.to_le_bytes());
    out.extend_from_slice(&resources.capability_call_limit.to_le_bytes());
    out
}

pub fn decode_resources(bytes: &[u8], section: &str) -> Result<ResourceBudget, CanonicalError> {
    expect_len(bytes, 44, section, "graph.resources")?;
    Ok(ResourceBudget {
        fuel_limit: as_u64(&bytes[0..8], section, "resources.fuel_limit")?,
        memory_limit: as_u64(&bytes[8..16], section, "resources.memory_limit")?,
        timeout_ms: as_u64(&bytes[16..24], section, "resources.timeout_ms")?,
        input_limit: as_u64(&bytes[24..32], section, "resources.input_limit")?,
        output_limit: as_u64(&bytes[32..40], section, "resources.output_limit")?,
        capability_call_limit: as_u32(&bytes[40..44], section, "resources.capability_call_limit")?,
    })
}
