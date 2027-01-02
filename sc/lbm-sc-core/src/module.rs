//! Section framing, module canonical encoding and fail-closed module decoding.

use crate::contract::{
    CONTRACT_HASH_DOMAIN, MODULE_HASH_DOMAIN, canonical_contract_bytes, decode_contract_bytes,
    sha256_domain,
};
use crate::reader::{Reader, Writer};
use crate::types::{
    ABI_VERSION, ALL_SECTIONS, EvidenceBinding, FORMAT_VERSION, MAGIC, MAX_BLOCKS,
    MAX_CONSTANT_BYTES, MAX_CONTRACT_ENTRIES, MAX_FUNCTIONS, MAX_INSTRUCTIONS, MAX_SECTION_BYTES,
    MAX_TYPE_COUNT, MAX_VALUE_BYTES, SECTION_BUDGET, SECTION_CONSTANT_POOL, SECTION_EFFECTS,
    SECTION_EVIDENCE_BINDING, SECTION_FUNCTIONS, SECTION_HEADER, SECTION_SEMANTIC_CONTRACT,
    SECTION_TYPE_TABLE, ScBlock, ScBudget, ScCapabilityGrant, ScEffectTable, ScError, ScFunction,
    ScHash, ScHeader, ScInstr, ScModule, ScOp, ScType, ScValue, TypeDescriptor,
};
use crate::value::{
    decode_descriptor, decode_sc_type, decode_value_exact, descriptor_depth, encode_descriptor,
    encode_sc_type, encode_value, type_depth,
};

// Stable opcode bytes for the Stage A instruction set.
const OP_CONST: u8 = 1;
const OP_POP: u8 = 2;
const OP_DUP: u8 = 3;
const OP_ADD_U64: u8 = 4;
const OP_SUB_U64: u8 = 5;
const OP_MUL_U64: u8 = 6;
const OP_DIV_U64: u8 = 7;
const OP_REM_U64: u8 = 8;
const OP_EQ: u8 = 9;
const OP_NE: u8 = 10;
const OP_LT_U64: u8 = 11;
const OP_LE_U64: u8 = 12;
const OP_GT_U64: u8 = 13;
const OP_GE_U64: u8 = 14;
const OP_AND_BOOL: u8 = 15;
const OP_OR_BOOL: u8 = 16;
const OP_NOT_BOOL: u8 = 17;
const OP_HASH_SHA256: u8 = 18;
const OP_CAP_CALL: u8 = 19;
const OP_STRUCT_PACK: u8 = 20;
const OP_STRUCT_GET: u8 = 21;
const OP_ENUM_MAKE: u8 = 22;
const OP_ENUM_CASE: u8 = 23;
const OP_ENUM_PAYLOAD: u8 = 24;
const OP_TUPLE_PACK: u8 = 25;
const OP_TUPLE_GET: u8 = 26;
const OP_ARRAY_NEW: u8 = 27;
const OP_ARRAY_GET: u8 = 28;
const OP_ARRAY_SET: u8 = 29;
const OP_JUMP: u8 = 30;
const OP_BRANCH_IF: u8 = 31;
const OP_RETURN: u8 = 32;
const OP_LOAD_LOCAL: u8 = 33;
const OP_STORE_LOCAL: u8 = 34;
const OP_BIT_AND_U64: u8 = 35;
const OP_BIT_OR_U64: u8 = 36;
const OP_BIT_XOR_U64: u8 = 37;
const OP_SHL_U64: u8 = 38;
const OP_SHR_U64: u8 = 39;
const OP_BYTES_LEN: u8 = 40;
const OP_BYTES_GET: u8 = 41;
const OP_BYTES_SLICE: u8 = 42;
const OP_BYTES_CONCAT: u8 = 43;

/// Encode a canonical section stream: `[code: u32 LE][length: u64 LE][payload]...`.
///
/// Codes must be known (`1..=8`) and strictly ascending; payloads are capped by
/// `MAX_SECTION_BYTES`. No magic, version or ABI prefix is included.
pub fn encode_sections(sections: &[(u32, Vec<u8>)]) -> Result<Vec<u8>, ScError> {
    if sections.len() > ALL_SECTIONS.len() {
        return Err(ScError::LimitExceeded);
    }
    let mut w = Writer::with_capacity(64 + sections.len() * 16);
    let mut previous = 0u32;
    let total = MAX_SECTION_BYTES.saturating_mul(ALL_SECTIONS.len());
    for (code, payload) in sections {
        if !ALL_SECTIONS.contains(code) {
            return Err(ScError::UnknownSection);
        }
        if *code <= previous {
            return Err(if *code == previous {
                ScError::DuplicateSection
            } else {
                ScError::SectionOrder
            });
        }
        if payload.len() > MAX_SECTION_BYTES {
            return Err(ScError::LimitExceeded);
        }
        previous = *code;
        let len = u64::try_from(payload.len()).map_err(|_| ScError::LengthOverflow)?;
        w.u32_le(*code, total)?;
        w.u64_le(len, total)?;
        w.bytes(payload, total)?;
    }
    Ok(w.into_bytes())
}

/// Fail-closed decoder for a canonical section stream produced by [`encode_sections`].
///
/// Expects only the framed section stream (no magic, version or ABI prefix).
pub fn decode_sections(bytes: &[u8]) -> Result<Vec<(u32, Vec<u8>)>, ScError> {
    let mut r = Reader::new(bytes);
    let mut out = Vec::new();
    let mut previous = 0u32;
    while r.remaining() > 0 {
        let code = r.u32_le()?;
        if !ALL_SECTIONS.contains(&code) {
            return Err(ScError::UnknownSection);
        }
        if code <= previous {
            return Err(if code == previous {
                ScError::DuplicateSection
            } else {
                ScError::SectionOrder
            });
        }
        let len = r.u64_le()?;
        if len > MAX_SECTION_BYTES as u64 {
            return Err(ScError::LimitExceeded);
        }
        let len = usize::try_from(len).map_err(|_| ScError::LengthOverflow)?;
        let payload = r.take(len)?.to_vec();
        previous = code;
        out.push((code, payload));
    }
    r.finish()?;
    Ok(out)
}

/// Derive the evidence binding from already encoded canonical content sections.
fn binding_from_content(
    content: &[(u32, Vec<u8>)],
    ksir_hash: ScHash,
) -> Result<EvidenceBinding, ScError> {
    let canonical_section_bytes = encode_sections(content)?;
    let contract_bytes = content
        .iter()
        .find(|(code, _)| *code == SECTION_SEMANTIC_CONTRACT)
        .map(|(_, payload)| payload.as_slice())
        .ok_or(ScError::InvalidContract)?;
    Ok(EvidenceBinding {
        ksir_hash,
        semantic_contract_hash: sha256_domain(CONTRACT_HASH_DOMAIN, contract_bytes),
        module_hash: sha256_domain(MODULE_HASH_DOMAIN, &canonical_section_bytes),
    })
}

/// Recompute the canonical [`EvidenceBinding`] for `module` from its content.
///
/// `module_hash` is `SHA256("LBM02SC-MODULE-V0.1" || canonical_section_bytes)`,
/// where `canonical_section_bytes` is the canonical concatenation of all
/// content sections (`1..=7`). Section 8 carries the resulting hash itself, so
/// excluding it from the hash input is required to avoid circularity; any
/// modification of section 8 is still detected by the binding equality check.
pub fn compute_evidence_binding(module: &ScModule) -> Result<EvidenceBinding, ScError> {
    let content = content_sections(module)?;
    binding_from_content(&content, module.contract.ksir_hash)
}

/// Encode a complete canonical `LBM02SC` binary and return its recomputed
/// [`EvidenceBinding`] from the same canonical section pass.
///
/// Fails with [`ScError::HashMismatch`] unless `module.evidence_binding` equals
/// the recomputed binding, so the evidence binding can never be forged.
/// Callers that also need the hashes (e.g. the verifier) can use this single
/// pass instead of calling [`encode_module`] and [`compute_evidence_binding`]
/// separately.
pub fn encode_module_with_binding(
    module: &ScModule,
) -> Result<(Vec<u8>, EvidenceBinding), ScError> {
    let mut sections = content_sections(module)?;
    let expected = binding_from_content(&sections, module.contract.ksir_hash)?;
    if module.evidence_binding != expected {
        return Err(ScError::HashMismatch);
    }
    sections.push((
        SECTION_EVIDENCE_BINDING,
        encode_evidence_binding(&expected)?,
    ));
    let section_bytes = encode_sections(&sections)?;
    let mut out = Vec::with_capacity(MAGIC.len() + 2 + section_bytes.len());
    out.extend_from_slice(MAGIC);
    let version = FORMAT_VERSION.as_bytes();
    let version_len = u8::try_from(version.len()).map_err(|_| ScError::LimitExceeded)?;
    out.push(version_len);
    out.extend_from_slice(version);
    out.extend_from_slice(&ABI_VERSION.to_le_bytes());
    out.extend_from_slice(&section_bytes);
    Ok((out, expected))
}

/// Encode a complete canonical `LBM02SC` binary.
///
/// Fails with [`ScError::HashMismatch`] unless `module.evidence_binding` equals
/// [`compute_evidence_binding`], so the evidence binding can never be forged.
pub fn encode_module(module: &ScModule) -> Result<Vec<u8>, ScError> {
    encode_module_with_binding(module).map(|(bytes, _)| bytes)
}

/// Fail-closed structural and hash-consistency decoder for `LBM02SC` binaries.
///
/// Checks magic, version, ABI, canonical section framing, structural bounds,
/// canonical round-trip and evidence binding. Full V1–V9 semantic verification
/// is the responsibility of `lbm-sc-verifier`.
pub fn decode_module(bytes: &[u8]) -> Result<ScModule, ScError> {
    decode_module_with_binding(bytes).map(|(module, _)| module)
}

/// [`decode_module`] plus the recomputed canonical [`EvidenceBinding`].
///
/// Returning the binding from the same canonical encoding pass lets the
/// verifier reuse it without re-encoding the module a second time.
pub fn decode_module_with_binding(bytes: &[u8]) -> Result<(ScModule, EvidenceBinding), ScError> {
    if !bytes.starts_with(MAGIC) {
        return if bytes.starts_with(b"LBM0") {
            Err(ScError::UnsupportedFormat)
        } else {
            Err(ScError::InvalidMagic)
        };
    }
    let mut r = Reader::new(&bytes[MAGIC.len()..]);
    let version_len = usize::from(r.byte()?);
    let version_bytes = r.take(version_len)?;
    if std::str::from_utf8(version_bytes).map_err(|_| ScError::InvalidVersion)? != FORMAT_VERSION {
        return Err(ScError::InvalidVersion);
    }
    if r.u16_le()? != ABI_VERSION {
        return Err(ScError::InvalidVersion);
    }
    let sections = decode_sections(&bytes[MAGIC.len() + r.pos()..])?;
    if sections.len() != ALL_SECTIONS.len() {
        for (i, code) in ALL_SECTIONS.iter().enumerate() {
            if sections.get(i).map(|(c, _)| c) != Some(code) {
                return Err(ScError::MissingSection(*code));
            }
        }
    }
    let section = |expected: u32| -> Result<&[u8], ScError> {
        sections
            .iter()
            .find(|(code, _)| *code == expected)
            .map(|(_, payload)| payload.as_slice())
            .ok_or(ScError::MissingSection(expected))
    };

    let header = decode_header(section(SECTION_HEADER)?)?;
    let type_table = decode_type_table(section(SECTION_TYPE_TABLE)?)?;
    let constant_pool = decode_constant_pool(section(SECTION_CONSTANT_POOL)?, &type_table)?;
    let functions = decode_functions(section(SECTION_FUNCTIONS)?, &type_table)?;
    let contract_bytes = section(SECTION_SEMANTIC_CONTRACT)?;
    let contract = decode_contract_bytes(contract_bytes)?;
    if canonical_contract_bytes(&contract)? != contract_bytes {
        return Err(ScError::InvalidContract);
    }
    for entry in &contract.semantic_type_registry {
        if usize::try_from(entry.type_index)
            .ok()
            .and_then(|i| type_table.get(i))
            .is_none()
        {
            return Err(ScError::InvalidTypeIndex);
        }
    }
    let budget = decode_budget(section(SECTION_BUDGET)?)?;
    let effects = decode_effects(section(SECTION_EFFECTS)?)?;
    let evidence_binding = decode_evidence_binding(section(SECTION_EVIDENCE_BINDING)?)?;

    if usize::try_from(header.entry_function)
        .ok()
        .and_then(|i| functions.get(i))
        .is_none()
    {
        return Err(ScError::InvalidContract);
    }

    let module = ScModule {
        header,
        type_table,
        constant_pool,
        functions,
        contract,
        budget,
        effects,
        evidence_binding,
    };
    let (encoded, binding) = encode_module_with_binding(&module)?;
    if module.evidence_binding != binding {
        return Err(ScError::HashMismatch);
    }
    if encoded != bytes {
        return Err(ScError::InvalidContract);
    }
    Ok((module, binding))
}

fn content_sections(module: &ScModule) -> Result<Vec<(u32, Vec<u8>)>, ScError> {
    if module.type_table.len() > MAX_TYPE_COUNT || module.functions.len() > MAX_FUNCTIONS {
        return Err(ScError::LimitExceeded);
    }
    let mut sections = Vec::with_capacity(8);
    sections.push((SECTION_HEADER, encode_header(&module.header)?));
    sections.push((SECTION_TYPE_TABLE, encode_type_table(&module.type_table)?));
    sections.push((
        SECTION_CONSTANT_POOL,
        encode_constant_pool(&module.constant_pool, &module.type_table)?,
    ));
    sections.push((SECTION_FUNCTIONS, encode_functions(&module.functions)?));
    sections.push((
        SECTION_SEMANTIC_CONTRACT,
        canonical_contract_bytes(&module.contract)?,
    ));
    sections.push((SECTION_BUDGET, encode_budget(&module.budget)?));
    sections.push((SECTION_EFFECTS, encode_effects(&module.effects)?));
    Ok(sections)
}

fn encode_header(header: &ScHeader) -> Result<Vec<u8>, ScError> {
    let mut w = Writer::new();
    w.string(&header.module_name, MAX_SECTION_BYTES)?;
    w.hash(&header.source_hash, MAX_SECTION_BYTES)?;
    w.u32_le(header.entry_function, MAX_SECTION_BYTES)?;
    Ok(w.into_bytes())
}

fn decode_header(payload: &[u8]) -> Result<ScHeader, ScError> {
    let mut r = Reader::new(payload);
    let header = ScHeader {
        module_name: r.string()?,
        source_hash: r.hash()?,
        entry_function: r.u32_le()?,
    };
    r.finish()?;
    Ok(header)
}

fn encode_type_table(table: &[TypeDescriptor]) -> Result<Vec<u8>, ScError> {
    if table.len() > MAX_TYPE_COUNT {
        return Err(ScError::LimitExceeded);
    }
    let mut w = Writer::new();
    w.u32_le(
        u32::try_from(table.len()).map_err(|_| ScError::LimitExceeded)?,
        MAX_SECTION_BYTES,
    )?;
    for desc in table {
        let encoded = encode_descriptor(desc)?;
        w.u32_le(
            u32::try_from(encoded.len()).map_err(|_| ScError::LimitExceeded)?,
            MAX_SECTION_BYTES,
        )?;
        w.bytes(&encoded, MAX_SECTION_BYTES)?;
    }
    Ok(w.into_bytes())
}

fn decode_type_table(payload: &[u8]) -> Result<Vec<TypeDescriptor>, ScError> {
    let mut r = Reader::new(payload);
    let count = r.bounded_count(MAX_TYPE_COUNT)?;
    let mut table = Vec::with_capacity(count);
    for _ in 0..count {
        let len = usize::try_from(r.u32_le()?).map_err(|_| ScError::LimitExceeded)?;
        if len > MAX_SECTION_BYTES {
            return Err(ScError::LimitExceeded);
        }
        let mut desc_reader = Reader::new(r.take(len)?);
        let desc = decode_descriptor(&mut desc_reader)?;
        desc_reader.finish()?;
        table.push(desc);
    }
    r.finish()?;
    for desc in &table {
        descriptor_depth(desc, &table)?;
    }
    Ok(table)
}

fn encode_constant_pool(
    pool: &[ScValue],
    type_table: &[TypeDescriptor],
) -> Result<Vec<u8>, ScError> {
    let mut w = Writer::new();
    let count = u32::try_from(pool.len()).map_err(|_| ScError::LimitExceeded)?;
    w.u32_le(count, MAX_CONSTANT_LIMIT)?;
    for value in pool {
        let encoded = encode_value(value, type_table)?;
        w.u32_le(
            u32::try_from(encoded.len()).map_err(|_| ScError::LimitExceeded)?,
            MAX_CONSTANT_LIMIT,
        )?;
        w.bytes(&encoded, MAX_CONSTANT_LIMIT)?;
    }
    Ok(w.into_bytes())
}

const MAX_CONSTANT_LIMIT: usize = MAX_CONSTANT_BYTES;

fn decode_constant_pool(
    payload: &[u8],
    type_table: &[TypeDescriptor],
) -> Result<Vec<ScValue>, ScError> {
    let mut r = Reader::new(payload);
    let count = r.bounded_count(MAX_CONSTANT_LIMIT)?;
    let mut pool = Vec::with_capacity(count);
    for _ in 0..count {
        let len = usize::try_from(r.u32_le()?).map_err(|_| ScError::LimitExceeded)?;
        if len > MAX_VALUE_BYTES || len > MAX_CONSTANT_LIMIT {
            return Err(ScError::LimitExceeded);
        }
        let raw = r.take(len)?;
        let value = decode_value_exact(raw, type_table)?;
        if encode_value(&value, type_table)? != raw {
            return Err(ScError::InvalidContract);
        }
        pool.push(value);
    }
    if r.pos() > MAX_CONSTANT_LIMIT {
        return Err(ScError::LimitExceeded);
    }
    r.finish()?;
    Ok(pool)
}

fn encode_type_vec(types: &[ScType], w: &mut Writer) -> Result<(), ScError> {
    w.u32_le(
        u32::try_from(types.len()).map_err(|_| ScError::LimitExceeded)?,
        MAX_SECTION_BYTES,
    )?;
    for ty in types {
        encode_sc_type(ty, w, MAX_SECTION_BYTES, 1)?;
    }
    Ok(())
}

fn decode_type_vec(
    r: &mut Reader<'_>,
    type_table: &[TypeDescriptor],
) -> Result<Vec<ScType>, ScError> {
    let count = r.bounded_count(MAX_TYPE_COUNT)?;
    let mut types = Vec::with_capacity(count);
    for _ in 0..count {
        let ty = decode_sc_type(r, 1)?;
        type_depth(&ty, type_table)?;
        types.push(ty);
    }
    Ok(types)
}

fn encode_functions(functions: &[ScFunction]) -> Result<Vec<u8>, ScError> {
    if functions.len() > MAX_FUNCTIONS {
        return Err(ScError::LimitExceeded);
    }
    let mut w = Writer::new();
    w.u32_le(
        u32::try_from(functions.len()).map_err(|_| ScError::LimitExceeded)?,
        MAX_SECTION_BYTES,
    )?;
    let mut total_blocks = 0usize;
    let mut total_instructions = 0usize;
    for f in functions {
        w.string(&f.name, MAX_SECTION_BYTES)?;
        encode_type_vec(&f.params, &mut w)?;
        encode_type_vec(&f.returns, &mut w)?;
        total_blocks = total_blocks
            .checked_add(f.blocks.len())
            .ok_or(ScError::LengthOverflow)?;
        if total_blocks > MAX_BLOCKS {
            return Err(ScError::LimitExceeded);
        }
        w.u32_le(
            u32::try_from(f.blocks.len()).map_err(|_| ScError::LimitExceeded)?,
            MAX_SECTION_BYTES,
        )?;
        for block in &f.blocks {
            total_instructions = total_instructions
                .checked_add(block.instructions.len())
                .ok_or(ScError::LengthOverflow)?;
            if total_instructions > MAX_INSTRUCTIONS {
                return Err(ScError::LimitExceeded);
            }
            encode_type_vec(&block.input_types, &mut w)?;
            w.u32_le(
                u32::try_from(block.instructions.len()).map_err(|_| ScError::LimitExceeded)?,
                MAX_SECTION_BYTES,
            )?;
            for instr in &block.instructions {
                encode_instr(instr, &mut w)?;
            }
        }
    }
    Ok(w.into_bytes())
}

fn decode_functions(
    payload: &[u8],
    type_table: &[TypeDescriptor],
) -> Result<Vec<ScFunction>, ScError> {
    let mut r = Reader::new(payload);
    let count = r.bounded_count(MAX_FUNCTIONS)?;
    let mut functions = Vec::with_capacity(count);
    let mut total_blocks = 0usize;
    let mut total_instructions = 0usize;
    for _ in 0..count {
        let name = r.string()?;
        let params = decode_type_vec(&mut r, type_table)?;
        let returns = decode_type_vec(&mut r, type_table)?;
        let block_count = r.bounded_count(MAX_BLOCKS)?;
        total_blocks = total_blocks
            .checked_add(block_count)
            .ok_or(ScError::LengthOverflow)?;
        if total_blocks > MAX_BLOCKS {
            return Err(ScError::LimitExceeded);
        }
        let mut blocks = Vec::with_capacity(block_count);
        for _ in 0..block_count {
            let input_types = decode_type_vec(&mut r, type_table)?;
            let instr_count = r.bounded_count(MAX_INSTRUCTIONS)?;
            total_instructions = total_instructions
                .checked_add(instr_count)
                .ok_or(ScError::LengthOverflow)?;
            if total_instructions > MAX_INSTRUCTIONS {
                return Err(ScError::LimitExceeded);
            }
            let mut instructions = Vec::with_capacity(instr_count);
            for _ in 0..instr_count {
                instructions.push(decode_instr(&mut r)?);
            }
            blocks.push(ScBlock {
                input_types,
                instructions,
            });
        }
        functions.push(ScFunction {
            name,
            params,
            returns,
            blocks,
        });
    }
    r.finish()?;
    Ok(functions)
}

fn encode_instr(instr: &ScInstr, w: &mut Writer) -> Result<(), ScError> {
    let op = instr.op;
    match op {
        ScOp::Const { index } => {
            w.byte(OP_CONST, MAX_SECTION_BYTES)?;
            w.u32_le(index, MAX_SECTION_BYTES)?;
        }
        ScOp::Pop => w.byte(OP_POP, MAX_SECTION_BYTES)?,
        ScOp::Dup => w.byte(OP_DUP, MAX_SECTION_BYTES)?,
        ScOp::AddU64 => w.byte(OP_ADD_U64, MAX_SECTION_BYTES)?,
        ScOp::SubU64 => w.byte(OP_SUB_U64, MAX_SECTION_BYTES)?,
        ScOp::MulU64 => w.byte(OP_MUL_U64, MAX_SECTION_BYTES)?,
        ScOp::DivU64 => w.byte(OP_DIV_U64, MAX_SECTION_BYTES)?,
        ScOp::RemU64 => w.byte(OP_REM_U64, MAX_SECTION_BYTES)?,
        ScOp::Eq => w.byte(OP_EQ, MAX_SECTION_BYTES)?,
        ScOp::Ne => w.byte(OP_NE, MAX_SECTION_BYTES)?,
        ScOp::LtU64 => w.byte(OP_LT_U64, MAX_SECTION_BYTES)?,
        ScOp::LeU64 => w.byte(OP_LE_U64, MAX_SECTION_BYTES)?,
        ScOp::GtU64 => w.byte(OP_GT_U64, MAX_SECTION_BYTES)?,
        ScOp::GeU64 => w.byte(OP_GE_U64, MAX_SECTION_BYTES)?,
        ScOp::AndBool => w.byte(OP_AND_BOOL, MAX_SECTION_BYTES)?,
        ScOp::OrBool => w.byte(OP_OR_BOOL, MAX_SECTION_BYTES)?,
        ScOp::NotBool => w.byte(OP_NOT_BOOL, MAX_SECTION_BYTES)?,
        ScOp::HashSha256 => w.byte(OP_HASH_SHA256, MAX_SECTION_BYTES)?,
        ScOp::CapCall { index } => {
            w.byte(OP_CAP_CALL, MAX_SECTION_BYTES)?;
            w.u32_le(index, MAX_SECTION_BYTES)?;
        }
        ScOp::StructPack { type_index } => {
            w.byte(OP_STRUCT_PACK, MAX_SECTION_BYTES)?;
            w.u32_le(type_index, MAX_SECTION_BYTES)?;
        }
        ScOp::StructGet {
            type_index,
            field_index,
        } => {
            w.byte(OP_STRUCT_GET, MAX_SECTION_BYTES)?;
            w.u32_le(type_index, MAX_SECTION_BYTES)?;
            w.u32_le(field_index, MAX_SECTION_BYTES)?;
        }
        ScOp::EnumMake {
            type_index,
            variant_index,
        } => {
            w.byte(OP_ENUM_MAKE, MAX_SECTION_BYTES)?;
            w.u32_le(type_index, MAX_SECTION_BYTES)?;
            w.u32_le(variant_index, MAX_SECTION_BYTES)?;
        }
        ScOp::EnumCase { type_index } => {
            w.byte(OP_ENUM_CASE, MAX_SECTION_BYTES)?;
            w.u32_le(type_index, MAX_SECTION_BYTES)?;
        }
        ScOp::EnumPayload {
            type_index,
            variant_index,
        } => {
            w.byte(OP_ENUM_PAYLOAD, MAX_SECTION_BYTES)?;
            w.u32_le(type_index, MAX_SECTION_BYTES)?;
            w.u32_le(variant_index, MAX_SECTION_BYTES)?;
        }
        ScOp::TuplePack { count } => {
            w.byte(OP_TUPLE_PACK, MAX_SECTION_BYTES)?;
            w.u32_le(count, MAX_SECTION_BYTES)?;
        }
        ScOp::TupleGet { index } => {
            w.byte(OP_TUPLE_GET, MAX_SECTION_BYTES)?;
            w.u32_le(index, MAX_SECTION_BYTES)?;
        }
        ScOp::ArrayNew {
            elem_type_index,
            len,
        } => {
            w.byte(OP_ARRAY_NEW, MAX_SECTION_BYTES)?;
            w.u32_le(elem_type_index, MAX_SECTION_BYTES)?;
            w.u64_le(len, MAX_SECTION_BYTES)?;
        }
        ScOp::ArrayGet { elem_type_index } => {
            w.byte(OP_ARRAY_GET, MAX_SECTION_BYTES)?;
            w.u32_le(elem_type_index, MAX_SECTION_BYTES)?;
        }
        ScOp::ArraySet { elem_type_index } => {
            w.byte(OP_ARRAY_SET, MAX_SECTION_BYTES)?;
            w.u32_le(elem_type_index, MAX_SECTION_BYTES)?;
        }
        ScOp::Jump { target } => {
            w.byte(OP_JUMP, MAX_SECTION_BYTES)?;
            w.u32_le(target, MAX_SECTION_BYTES)?;
        }
        ScOp::BranchIf { target } => {
            w.byte(OP_BRANCH_IF, MAX_SECTION_BYTES)?;
            w.u32_le(target, MAX_SECTION_BYTES)?;
        }
        ScOp::Return => w.byte(OP_RETURN, MAX_SECTION_BYTES)?,
        ScOp::LoadLocal { index } => {
            w.byte(OP_LOAD_LOCAL, MAX_SECTION_BYTES)?;
            w.u32_le(index, MAX_SECTION_BYTES)?;
        }
        ScOp::StoreLocal { index } => {
            w.byte(OP_STORE_LOCAL, MAX_SECTION_BYTES)?;
            w.u32_le(index, MAX_SECTION_BYTES)?;
        }
        ScOp::BitAndU64 => w.byte(OP_BIT_AND_U64, MAX_SECTION_BYTES)?,
        ScOp::BitOrU64 => w.byte(OP_BIT_OR_U64, MAX_SECTION_BYTES)?,
        ScOp::BitXorU64 => w.byte(OP_BIT_XOR_U64, MAX_SECTION_BYTES)?,
        ScOp::ShlU64 => w.byte(OP_SHL_U64, MAX_SECTION_BYTES)?,
        ScOp::ShrU64 => w.byte(OP_SHR_U64, MAX_SECTION_BYTES)?,
        ScOp::BytesLen => w.byte(OP_BYTES_LEN, MAX_SECTION_BYTES)?,
        ScOp::BytesGet => w.byte(OP_BYTES_GET, MAX_SECTION_BYTES)?,
        ScOp::BytesSlice => w.byte(OP_BYTES_SLICE, MAX_SECTION_BYTES)?,
        ScOp::BytesConcat => w.byte(OP_BYTES_CONCAT, MAX_SECTION_BYTES)?,
    }
    w.opt_span(&instr.span, MAX_SECTION_BYTES)
}

fn decode_instr(r: &mut Reader<'_>) -> Result<ScInstr, ScError> {
    let op = match r.byte()? {
        OP_CONST => ScOp::Const { index: r.u32_le()? },
        OP_POP => ScOp::Pop,
        OP_DUP => ScOp::Dup,
        OP_ADD_U64 => ScOp::AddU64,
        OP_SUB_U64 => ScOp::SubU64,
        OP_MUL_U64 => ScOp::MulU64,
        OP_DIV_U64 => ScOp::DivU64,
        OP_REM_U64 => ScOp::RemU64,
        OP_EQ => ScOp::Eq,
        OP_NE => ScOp::Ne,
        OP_LT_U64 => ScOp::LtU64,
        OP_LE_U64 => ScOp::LeU64,
        OP_GT_U64 => ScOp::GtU64,
        OP_GE_U64 => ScOp::GeU64,
        OP_AND_BOOL => ScOp::AndBool,
        OP_OR_BOOL => ScOp::OrBool,
        OP_NOT_BOOL => ScOp::NotBool,
        OP_HASH_SHA256 => ScOp::HashSha256,
        OP_CAP_CALL => ScOp::CapCall { index: r.u32_le()? },
        OP_STRUCT_PACK => ScOp::StructPack {
            type_index: r.u32_le()?,
        },
        OP_STRUCT_GET => ScOp::StructGet {
            type_index: r.u32_le()?,
            field_index: r.u32_le()?,
        },
        OP_ENUM_MAKE => ScOp::EnumMake {
            type_index: r.u32_le()?,
            variant_index: r.u32_le()?,
        },
        OP_ENUM_CASE => ScOp::EnumCase {
            type_index: r.u32_le()?,
        },
        OP_ENUM_PAYLOAD => ScOp::EnumPayload {
            type_index: r.u32_le()?,
            variant_index: r.u32_le()?,
        },
        OP_TUPLE_PACK => ScOp::TuplePack { count: r.u32_le()? },
        OP_TUPLE_GET => ScOp::TupleGet { index: r.u32_le()? },
        OP_ARRAY_NEW => ScOp::ArrayNew {
            elem_type_index: r.u32_le()?,
            len: r.u64_le()?,
        },
        OP_ARRAY_GET => ScOp::ArrayGet {
            elem_type_index: r.u32_le()?,
        },
        OP_ARRAY_SET => ScOp::ArraySet {
            elem_type_index: r.u32_le()?,
        },
        OP_JUMP => ScOp::Jump {
            target: r.u32_le()?,
        },
        OP_BRANCH_IF => ScOp::BranchIf {
            target: r.u32_le()?,
        },
        OP_RETURN => ScOp::Return,
        OP_LOAD_LOCAL => ScOp::LoadLocal { index: r.u32_le()? },
        OP_STORE_LOCAL => ScOp::StoreLocal { index: r.u32_le()? },
        OP_BIT_AND_U64 => ScOp::BitAndU64,
        OP_BIT_OR_U64 => ScOp::BitOrU64,
        OP_BIT_XOR_U64 => ScOp::BitXorU64,
        OP_SHL_U64 => ScOp::ShlU64,
        OP_SHR_U64 => ScOp::ShrU64,
        OP_BYTES_LEN => ScOp::BytesLen,
        OP_BYTES_GET => ScOp::BytesGet,
        OP_BYTES_SLICE => ScOp::BytesSlice,
        OP_BYTES_CONCAT => ScOp::BytesConcat,
        _ => return Err(ScError::InvalidOpcode),
    };
    Ok(ScInstr {
        op,
        span: r.opt_span()?,
    })
}

fn encode_budget(budget: &ScBudget) -> Result<Vec<u8>, ScError> {
    let mut w = Writer::with_capacity(48);
    for v in [
        budget.fuel,
        budget.memory,
        budget.timeout,
        budget.input,
        budget.output,
        budget.capcalls,
    ] {
        w.u64_le(v, 48)?;
    }
    Ok(w.into_bytes())
}

fn decode_budget(payload: &[u8]) -> Result<ScBudget, ScError> {
    let mut r = Reader::new(payload);
    let budget = ScBudget {
        fuel: r.u64_le()?,
        memory: r.u64_le()?,
        timeout: r.u64_le()?,
        input: r.u64_le()?,
        output: r.u64_le()?,
        capcalls: r.u64_le()?,
    };
    r.finish()?;
    Ok(budget)
}

fn encode_effects(effects: &ScEffectTable) -> Result<Vec<u8>, ScError> {
    if effects.grants.len() > MAX_CONTRACT_ENTRIES {
        return Err(ScError::LimitExceeded);
    }
    let mut w = Writer::new();
    w.u64_le(effects.effects, MAX_SECTION_BYTES)?;
    w.u32_le(
        u32::try_from(effects.grants.len()).map_err(|_| ScError::LimitExceeded)?,
        MAX_SECTION_BYTES,
    )?;
    for g in &effects.grants {
        w.string(&g.name, MAX_SECTION_BYTES)?;
        w.string(&g.operation, MAX_SECTION_BYTES)?;
        w.string(&g.resource, MAX_SECTION_BYTES)?;
        w.u64_le(g.quota, MAX_SECTION_BYTES)?;
        w.string(&g.revocation_id, MAX_SECTION_BYTES)?;
        w.u64_le(g.expiry, MAX_SECTION_BYTES)?;
    }
    Ok(w.into_bytes())
}

fn decode_effects(payload: &[u8]) -> Result<ScEffectTable, ScError> {
    let mut r = Reader::new(payload);
    let effects = r.u64_le()?;
    let count = r.bounded_count(MAX_CONTRACT_ENTRIES)?;
    let mut grants = Vec::with_capacity(count);
    for _ in 0..count {
        grants.push(ScCapabilityGrant {
            name: r.string()?,
            operation: r.string()?,
            resource: r.string()?,
            quota: r.u64_le()?,
            revocation_id: r.string()?,
            expiry: r.u64_le()?,
        });
    }
    r.finish()?;
    Ok(ScEffectTable { effects, grants })
}

fn encode_evidence_binding(binding: &EvidenceBinding) -> Result<Vec<u8>, ScError> {
    let mut w = Writer::with_capacity(96);
    w.hash(&binding.ksir_hash, 96)?;
    w.hash(&binding.semantic_contract_hash, 96)?;
    w.hash(&binding.module_hash, 96)?;
    Ok(w.into_bytes())
}

fn decode_evidence_binding(payload: &[u8]) -> Result<EvidenceBinding, ScError> {
    let mut r = Reader::new(payload);
    let binding = EvidenceBinding {
        ksir_hash: r.hash()?,
        semantic_contract_hash: r.hash()?,
        module_hash: r.hash()?,
    };
    r.finish()?;
    Ok(binding)
}
