//! Verification rules V1, V2, V4–V9 (V3 lives in [`crate::stack`]).

use std::collections::BTreeSet;

use lbm_sc_core::{
    ABI_VERSION, EvidenceBinding, FORMAT_VERSION, MAGIC, MAX_ARRAY_LEN, MAX_CONSTANT_BYTES,
    MAX_CONTRACT_ENTRIES, MAX_DEPTH, MAX_FUNCTIONS, MAX_TYPE_COUNT, MAX_VALUE_BYTES, ScError,
    ScHash, ScModule, ScOp, ScType, ScValue, SemanticDomain, SemanticTypeEntry, TypeDescriptor,
    canonical_contract_bytes, decode_sections, decode_value_exact, descriptor_depth,
    encode_module_with_binding, encode_value, semantic_contract_hash, type_depth,
    value_matches_type,
};

use crate::VerifyPolicy;

/// Local equivalent of core's private `MAX_FIELDS`.
pub(crate) const MAX_FIELDS: usize = 1024;
/// Hard ceiling on declared fuel, independent of policy.
pub(crate) const MAX_FUEL_CEILING: u64 = 100_000_000;
/// Hard ceiling on declared timeout units, independent of policy.
pub(crate) const MAX_TIMEOUT_CEILING: u64 = 1_000_000_000;

/// Resolve a `type_table` index to its executable `ScType` (aliases expand).
pub(crate) fn resolved_type(index: u32, type_table: &[TypeDescriptor]) -> Result<ScType, String> {
    let idx = usize::try_from(index).map_err(|_| format!("type_index {index} overflows usize"))?;
    let desc = type_table.get(idx).ok_or_else(|| {
        format!(
            "type_index {index} out of bounds (table len {})",
            type_table.len()
        )
    })?;
    Ok(match desc {
        TypeDescriptor::Struct { .. } => ScType::Struct(index),
        TypeDescriptor::Enum { .. } => ScType::Enum(index),
        TypeDescriptor::Alias { ty, .. } => ty.clone(),
    })
}

/// Infer the exact static `ScType` of a canonical constant value.
pub(crate) fn type_of_constant(
    value: &ScValue,
    type_table: &[TypeDescriptor],
) -> Result<ScType, String> {
    let ty = match value {
        ScValue::Unit => ScType::Unit,
        ScValue::Bool(_) => ScType::Bool,
        ScValue::U64(_) => ScType::U64,
        ScValue::Bytes(_) => ScType::Bytes,
        ScValue::Hash256(_) => ScType::Hash256,
        ScValue::Struct(index, _) => resolved_type(*index, type_table)?,
        ScValue::Enum(index, _, _) => resolved_type(*index, type_table)?,
        ScValue::Tuple(elems) => {
            if elems.len() > MAX_FIELDS {
                return Err(format!("tuple arity {} exceeds {MAX_FIELDS}", elems.len()));
            }
            let mut tys = Vec::with_capacity(elems.len());
            for elem in elems {
                tys.push(type_of_constant(elem, type_table)?);
            }
            ScType::Tuple(tys)
        }
        ScValue::Array(elem_index, elems) => {
            if elems.len() as u64 > MAX_ARRAY_LEN {
                return Err(format!(
                    "array length {} exceeds {MAX_ARRAY_LEN}",
                    elems.len()
                ));
            }
            ScType::Array(
                Box::new(resolved_type(*elem_index, type_table)?),
                elems.len() as u64,
            )
        }
    };
    type_depth(&ty, type_table).map_err(|e| format!("static type depth invalid: {e}"))?;
    Ok(ty)
}

/// Conservative static byte size of a type, clamped at `limit + 1`.
fn static_size(
    ty: &ScType,
    type_table: &[TypeDescriptor],
    depth: usize,
    limit: u64,
) -> Result<u64, String> {
    let clamp = |v: u64| v.min(limit.saturating_add(1));
    if depth > MAX_DEPTH {
        return Err(format!(
            "static size computation exceeds MAX_DEPTH ({MAX_DEPTH})"
        ));
    }
    let size = match ty {
        ScType::Unit | ScType::Bool => 1,
        ScType::U64 => 8,
        ScType::Bytes => 0,
        ScType::Hash256 => 32,
        ScType::Struct(index) | ScType::Enum(index) => {
            let idx =
                usize::try_from(*index).map_err(|_| format!("type_index {index} out of bounds"))?;
            let desc = type_table
                .get(idx)
                .ok_or_else(|| format!("type_index {index} out of bounds"))?;
            match (ty, desc) {
                (ScType::Struct(_), TypeDescriptor::Struct { fields, .. }) => {
                    let mut sum = 1u64;
                    for (_, field_ty) in fields {
                        sum = clamp(sum.saturating_add(static_size(
                            field_ty,
                            type_table,
                            depth + 1,
                            limit,
                        )?));
                    }
                    sum
                }
                (ScType::Enum(_), TypeDescriptor::Enum { variants, .. }) => {
                    let mut max_payload = 0u64;
                    for (_, payload) in variants {
                        if let Some(field_ty) = payload {
                            max_payload = max_payload.max(static_size(
                                field_ty,
                                type_table,
                                depth + 1,
                                limit,
                            )?);
                        }
                    }
                    clamp(1u64.saturating_add(max_payload))
                }
                _ => return Err(format!("type_index {index} has wrong descriptor kind")),
            }
        }
        ScType::Tuple(elems) => {
            let mut sum = 1u64;
            for elem in elems {
                sum = clamp(sum.saturating_add(static_size(elem, type_table, depth + 1, limit)?));
            }
            sum
        }
        ScType::Array(elem, len) => {
            if *len > MAX_ARRAY_LEN {
                return Err(format!("array length {len} exceeds MAX_ARRAY_LEN"));
            }
            let elem_size = static_size(elem, type_table, depth + 1, limit)?;
            clamp(1u64.saturating_add(elem_size.saturating_mul(*len)))
        }
    };
    Ok(clamp(size))
}

/// V1: magic, version, ABI, canonical section framing (bytes entry point).
pub(crate) fn check_v1_bytes(bytes: &[u8], failures: &mut Vec<String>) {
    if !bytes.starts_with(MAGIC) {
        if bytes.starts_with(b"LBM0") {
            failures.push(
                "V1: unsupported-format: LBM0 (frozen LBM 0.1 / ABI 1) binary rejected; expected LBM02SC\\0"
                    .to_string(),
            );
        } else {
            failures.push("V1: invalid magic: expected LBM02SC\\0".to_string());
        }
        return;
    }
    let version_len = match bytes.get(8) {
        Some(&len) => usize::from(len),
        None => {
            failures.push("V1: missing format version length".to_string());
            return;
        }
    };
    let version_end = 9usize.saturating_add(version_len);
    let version = bytes
        .get(9..version_end)
        .and_then(|raw| std::str::from_utf8(raw).ok());
    if version != Some(FORMAT_VERSION) {
        failures.push(format!(
            "V1: invalid format version: expected {FORMAT_VERSION:?}, got {version:?}"
        ));
    }
    let abi_end = version_end.saturating_add(2);
    match bytes
        .get(version_end..abi_end)
        .and_then(|raw| raw.try_into().ok())
    {
        Some(abi) if u16::from_le_bytes(abi) == ABI_VERSION => {}
        _ => failures.push(format!("V1: invalid ABI version: expected {ABI_VERSION}")),
    }
    let section_bytes = match bytes.get(abi_end..) {
        Some(raw) => raw,
        None => {
            failures.push("V1: missing section stream".to_string());
            return;
        }
    };
    match decode_sections(section_bytes) {
        Ok(sections) => {
            if sections.len() != 8 {
                failures.push(format!(
                    "V1: expected exactly 8 canonical sections, got {}",
                    sections.len()
                ));
            }
            for (expected, (actual, _)) in (1u32..=8).zip(sections.iter()) {
                if *actual != expected {
                    failures.push(format!(
                        "V1: section order violation: expected code {expected}, got {actual}"
                    ));
                }
            }
        }
        Err(err) => failures.push(format!("V1: malformed section framing: {err}")),
    }
}

/// V1: canonical re-encoding of the module's section framing.
/// V1 count limits plus the canonical encode/framing check when no binding was
/// computed by the byte-level decoder. The resulting binding is reused by V5/V9.
pub(crate) fn check_v1_canonical(
    module: &ScModule,
    decoded_binding: Option<EvidenceBinding>,
    failures: &mut Vec<String>,
) -> Option<EvidenceBinding> {
    if module.type_table.len() > MAX_TYPE_COUNT {
        failures.push(format!(
            "V1: TYPE_TABLE count {} exceeds MAX_TYPE_COUNT ({MAX_TYPE_COUNT})",
            module.type_table.len()
        ));
    }
    if module.functions.len() > MAX_FUNCTIONS {
        failures.push(format!(
            "V1: functions count {} exceeds MAX_FUNCTIONS ({MAX_FUNCTIONS})",
            module.functions.len()
        ));
    }
    // A binding returned by `decode_module_with_binding` proves the exact
    // canonical byte round-trip, so V1 framing needs no second encode pass.
    if let Some(binding) = decoded_binding {
        return Some(binding);
    }
    match encode_module_with_binding(module) {
        Ok((bytes, binding)) => {
            let version_end = 9 + FORMAT_VERSION.len();
            let abi_end = version_end + 2;
            if let Err(err) = decode_sections(&bytes[abi_end..]) {
                failures.push(format!("V1: canonical section framing rejected: {err}"));
            }
            Some(binding)
        }
        Err(ScError::HashMismatch) => None, /* V9 reports the binding mismatch. */
        Err(
            ScError::DepthExceeded
            | ScError::InvalidTypeIndex
            | ScError::LimitExceeded
            | ScError::TypeMismatch,
        ) => None, /* V2/V3/V4 report structural canonicality failures. */
        Err(err) => {
            failures.push(format!("V1: canonical module encoding rejected: {err}"));
            None
        }
    }
}

fn check_unique_members<'a>(
    index: usize,
    name: &str,
    members: impl Iterator<Item = &'a String>,
    failures: &mut Vec<String>,
) {
    let members: Vec<&str> = members.map(String::as_str).collect();
    if members.len() > MAX_FIELDS {
        failures.push(format!(
            "V2: TYPE_TABLE[{index}] declaration count {} exceeds {MAX_FIELDS}",
            members.len()
        ));
    }
    let mut local = BTreeSet::new();
    for member in members {
        if !local.insert(member) {
            failures.push(format!(
                "V2: TYPE_TABLE[{index}] ({name}) duplicate member name {member:?}"
            ));
        }
    }
}

/// V2: structural type descriptors, acyclicity, depth, names and static size.
pub(crate) fn check_v2(module: &ScModule, policy: &VerifyPolicy, failures: &mut Vec<String>) {
    let table = &module.type_table;
    if table.len() > MAX_TYPE_COUNT {
        failures.push(format!(
            "V2: TYPE_TABLE count {} exceeds MAX_TYPE_COUNT ({MAX_TYPE_COUNT})",
            table.len()
        ));
    }
    let memory_budget = policy.max_memory.min(module.budget.memory);
    let mut names = BTreeSet::new();
    for (index, desc) in table.iter().enumerate() {
        let name = match desc {
            TypeDescriptor::Struct { name, fields } => {
                check_unique_members(index, name, fields.iter().map(|(n, _)| n), failures);
                name.as_str()
            }
            TypeDescriptor::Enum { name, variants } => {
                check_unique_members(index, name, variants.iter().map(|(n, _)| n), failures);
                name.as_str()
            }
            TypeDescriptor::Alias { name, .. } => name.as_str(),
        };
        if name.is_empty() || !names.insert(name) {
            failures.push(format!(
                "V2: TYPE_TABLE[{index}] duplicate or empty type name {name:?}"
            ));
        }
        if let Err(err) = descriptor_depth(desc, table) {
            failures.push(format!(
                "V2: TYPE_TABLE[{index}] malformed/cyclic/deep descriptor: {err}"
            ));
            continue;
        }
        let ty = match desc {
            TypeDescriptor::Struct { .. } => ScType::Struct(index as u32),
            TypeDescriptor::Enum { .. } => ScType::Enum(index as u32),
            TypeDescriptor::Alias { ty, .. } => ty.clone(),
        };
        match static_size(&ty, table, 1, memory_budget) {
            Ok(size) if size > memory_budget => failures.push(format!(
                "V2: TYPE_TABLE[{index}] static size {size} exceeds memory budget {memory_budget}"
            )),
            Ok(_) => {}
            Err(err) => failures.push(format!("V2: TYPE_TABLE[{index}] static size: {err}")),
        }
    }
}

/// V4: constant pool canonical round-trip, static typing and byte ceilings.
pub(crate) fn check_v4(module: &ScModule, failures: &mut Vec<String>) {
    let table = &module.type_table;
    let mut total_bytes = 0usize;
    for (index, value) in module.constant_pool.iter().enumerate() {
        let encoded = match encode_value(value, table) {
            Ok(bytes) => bytes,
            Err(err) => {
                failures.push(format!(
                    "V4: constant_pool[{index}] cannot encode canonically: {err}"
                ));
                continue;
            }
        };
        if encoded.len() > MAX_VALUE_BYTES {
            failures.push(format!(
                "V4: constant_pool[{index}] length {} exceeds MAX_VALUE_BYTES",
                encoded.len()
            ));
        }
        total_bytes = total_bytes.saturating_add(encoded.len());
        if total_bytes > MAX_CONSTANT_BYTES {
            failures.push(format!(
                "V4: constant pool total bytes {total_bytes} exceeds MAX_CONSTANT_BYTES ({MAX_CONSTANT_BYTES})"
            ));
            break;
        }
        match decode_value_exact(&encoded, table) {
            Ok(decoded) if &decoded == value => match encode_value(&decoded, table) {
                Ok(reencoded) if reencoded == encoded => {}
                Ok(_) => failures.push(format!(
                    "V4: constant_pool[{index}] re-encoding differs from canonical bytes"
                )),
                Err(err) => failures.push(format!(
                    "V4: constant_pool[{index}] re-encoding failed: {err}"
                )),
            },
            Ok(_) => failures.push(format!(
                "V4: constant_pool[{index}] decode round-trip changed value"
            )),
            Err(err) => failures.push(format!(
                "V4: constant_pool[{index}] decode_value_exact failed: {err}"
            )),
        }
        match type_of_constant(value, table) {
            Ok(ty) => {
                if let Err(err) = value_matches_type(value, &ty, table) {
                    failures.push(format!(
                        "V4: constant_pool[{index}] does not match its static type {ty:?}: {err}"
                    ));
                } else if !value_matches_type(value, &ty, table).unwrap_or(false) {
                    failures.push(format!(
                        "V4: constant_pool[{index}] value/type mismatch for {ty:?}"
                    ));
                }
            }
            Err(err) => failures.push(format!(
                "V4: constant_pool[{index}] invalid static type: {err}"
            )),
        }
    }
}

/// V5: canonical semantic contract, hash binding and domain/type compatibility.
pub(crate) fn check_v5(
    module: &ScModule,
    computed_contract_hash: Option<&ScHash>,
    failures: &mut Vec<String>,
) {
    let contract = &module.contract;
    match canonical_contract_bytes(contract) {
        Ok(_) => {}
        Err(err) => failures.push(format!("V5: SEMANTIC_CONTRACT not canonical: {err}")),
    }
    let hash = match computed_contract_hash {
        Some(hash) => Ok(*hash),
        None => semantic_contract_hash(contract),
    };
    match hash {
        Ok(hash) if hash != module.evidence_binding.semantic_contract_hash => {
            failures.push(format!(
                "V5: semantic_contract_hash mismatch: computed {}, declared {}",
                hex::encode(hash),
                hex::encode(module.evidence_binding.semantic_contract_hash)
            ))
        }
        Ok(_) => {}
        Err(err) => failures.push(format!("V5: semantic_contract_hash failed: {err}")),
    }
    if contract.ksir_hash != module.evidence_binding.ksir_hash {
        failures.push(format!(
            "V5: ksir_hash mismatch: contract {} vs binding {}",
            hex::encode(contract.ksir_hash),
            hex::encode(module.evidence_binding.ksir_hash)
        ));
    }
    for (index, entry) in contract.semantic_type_registry.iter().enumerate() {
        check_semantic_type_entry(index, entry, module, failures);
    }
}

fn check_semantic_type_entry(
    index: usize,
    entry: &SemanticTypeEntry,
    module: &ScModule,
    failures: &mut Vec<String>,
) {
    let table = &module.type_table;
    let ty = match resolved_type(entry.type_index, table) {
        Ok(ty) => ty,
        Err(err) => {
            failures.push(format!(
                "V5: semantic_type_registry[{index}] invalid type_index: {err}"
            ));
            return;
        }
    };
    if let Err(err) = type_depth(&ty, table) {
        failures.push(format!(
            "V5: semantic_type_registry[{index}] invalid type depth: {err}"
        ));
        return;
    }
    if entry.type_id.is_empty() {
        failures.push(format!("V5: semantic_type_registry[{index}] empty type_id"));
        return;
    }
    let domain_prefix = match entry.domain {
        SemanticDomain::Material => "Material",
        SemanticDomain::Symbol => "Symbol",
        SemanticDomain::Meaning => "Meaning",
    };
    for prefix in ["Material", "Symbol", "Meaning"] {
        if entry.type_id.starts_with(prefix)
            && entry.type_id.as_bytes().get(prefix.len()) == Some(&b'/')
            && prefix != domain_prefix
        {
            failures.push(format!(
                "V5: semantic_type_registry[{index}] domain {:?} conflicts with type_id {:?}",
                entry.domain, entry.type_id
            ));
        }
    }
    let leaf = entry.type_id.rsplit('/').next().unwrap_or("");
    let primitive = match leaf {
        "Unit" => Some(ScType::Unit),
        "Bool" => Some(ScType::Bool),
        "U64" => Some(ScType::U64),
        "Bytes" => Some(ScType::Bytes),
        "Hash256" => Some(ScType::Hash256),
        _ => None,
    };
    if let Some(expected) = primitive {
        if ty != expected {
            failures.push(format!(
                "V5: semantic_type_registry[{index}] primitive type_id {:?} resolves to {ty:?}",
                entry.type_id
            ));
        }
        return;
    }
    let compatible = match entry.domain {
        SemanticDomain::Material => true,
        SemanticDomain::Symbol => !matches!(ty, ScType::Unit | ScType::Bool | ScType::U64),
        SemanticDomain::Meaning => matches!(
            ty,
            ScType::Struct(_) | ScType::Enum(_) | ScType::Tuple(_) | ScType::Array(_, _)
        ),
    };
    if !compatible {
        failures.push(format!(
            "V5: semantic_type_registry[{index}] domain {:?} incompatible with executable type {ty:?}",
            entry.domain
        ));
    }
}

/// V6: Harmony H1–H7 evidence, statuses and explicit authority.
pub(crate) fn check_v6(module: &ScModule, failures: &mut Vec<String>) {
    use lbm_sc_core::HarmonyStatus;

    let contract = &module.contract;
    let mut covered = [false; 7];
    for (index, rel) in contract.harmony_relations.iter().enumerate() {
        for slot in harmony_kind_slots(&rel.kind) {
            covered[slot] = true;
        }
        if rel.status != HarmonyStatus::Valid {
            failures.push(format!(
                "V6: harmony_relations[{index}] ({:?}, {:?}) has non-Valid status {:?}",
                rel.relation_id, rel.kind, rel.status
            ));
        }
    }
    for (slot, present) in covered.iter().enumerate() {
        if !present {
            failures.push(format!(
                "V6: missing Harmony H{} relation evidence",
                slot + 1
            ));
        }
    }
    for (index, constraint) in contract.harmony_constraints.iter().enumerate() {
        if constraint.status != HarmonyStatus::Valid {
            failures.push(format!(
                "V6: harmony_constraints[{index}] has non-Valid status {:?}",
                constraint.status
            ));
        }
    }
    for (index, authority) in contract.authority.iter().enumerate() {
        let declared = authority.declared.trim();
        if declared.eq_ignore_ascii_case("verified")
            || declared
                .to_ascii_lowercase()
                .contains("authority: verified")
            || declared.to_ascii_lowercase().contains("authority=verified")
        {
            failures.push(format!(
                "V6: authority[{index}] asserts compiler-declared authority: {:?}",
                authority.declared
            ));
        }
        if let Some(by) = &authority.authorized_by {
            if !is_explicit_identity(by) {
                failures.push(format!(
                    "V6: authority[{index}] authorized_by is natural-language text, not an explicit identity: {by:?}"
                ));
            }
        }
    }
}

fn harmony_kind_slots(kind: &str) -> Vec<usize> {
    let upper = kind.to_ascii_uppercase();
    let mut slots = Vec::new();
    for slot in 0..7 {
        let token = format!("H{}", slot + 1);
        for (start, _) in upper.match_indices(&token) {
            let next = upper.as_bytes().get(start + token.len()).copied();
            if next.is_none_or(|b| !b.is_ascii_digit()) {
                slots.push(slot);
                break;
            }
        }
    }
    slots
}

fn is_explicit_identity(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return false;
    }
    if trimmed.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let allowed =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '@' | '.' | ':');
    if !trimmed.chars().all(allowed) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    ![
        "verified",
        "intent",
        "mapping",
        "condition",
        "natural-language",
    ]
    .contains(&lower.as_str())
}

/// V7: declared effects, capability grants and `CapCall` coverage.
pub(crate) fn check_v7(module: &ScModule, policy: &VerifyPolicy, failures: &mut Vec<String>) {
    let undeclared_effects = module.effects.effects & !policy.allowed_effects;
    if undeclared_effects != 0 {
        failures.push(format!(
            "V7: undeclared effect bits {undeclared_effects:#x} not in policy mask {:#x}",
            policy.allowed_effects
        ));
    }
    for (index, grant) in module.effects.grants.iter().enumerate() {
        if !policy.allowed_capabilities.contains(&grant.operation) {
            failures.push(format!(
                "V7: effects.grants[{index}] operation {:?} not in allowed_capabilities",
                grant.operation
            ));
        }
    }
    for (fi, function) in module.functions.iter().enumerate() {
        for (bi, block) in function.blocks.iter().enumerate() {
            for (ii, instr) in block.instructions.iter().enumerate() {
                if let ScOp::CapCall { index } = instr.op {
                    let idx = usize::try_from(index).unwrap_or(usize::MAX);
                    match module.effects.grants.get(idx) {
                        Some(grant) if policy.allowed_capabilities.contains(&grant.operation) => {}
                        Some(grant) => failures.push(format!(
                            "V7: function[{fi}] block[{bi}] instr[{ii}] CapCall({index}) grant operation {:?} not allowed",
                            grant.operation
                        )),
                        None => failures.push(format!(
                            "V7: function[{fi}] block[{bi}] instr[{ii}] CapCall({index}) out of grant bounds"
                        )),
                    }
                }
            }
        }
    }
}

/// V8: budget ceilings and entry function signature checks.
pub(crate) fn check_v8(module: &ScModule, policy: &VerifyPolicy, failures: &mut Vec<String>) {
    let budget = &module.budget;
    if budget.fuel > policy.max_fuel {
        failures.push(format!(
            "V8: budget.fuel {} exceeds policy.max_fuel {}",
            budget.fuel, policy.max_fuel
        ));
    }
    if budget.fuel > MAX_FUEL_CEILING {
        failures.push(format!(
            "V8: budget.fuel {} exceeds core ceiling {MAX_FUEL_CEILING}",
            budget.fuel
        ));
    }
    if budget.memory > policy.max_memory {
        failures.push(format!(
            "V8: budget.memory {} exceeds policy.max_memory {}",
            budget.memory, policy.max_memory
        ));
    }
    let memory_ceiling = MAX_VALUE_BYTES as u64;
    if budget.memory > memory_ceiling {
        failures.push(format!(
            "V8: budget.memory {} exceeds core ceiling {memory_ceiling}",
            budget.memory
        ));
    }
    if budget.timeout > MAX_TIMEOUT_CEILING {
        failures.push(format!(
            "V8: budget.timeout {} exceeds core ceiling {MAX_TIMEOUT_CEILING}",
            budget.timeout
        ));
    }
    if budget.input > memory_ceiling {
        failures.push(format!(
            "V8: budget.input {} exceeds core ceiling {memory_ceiling}",
            budget.input
        ));
    }
    if budget.output > memory_ceiling {
        failures.push(format!(
            "V8: budget.output {} exceeds core ceiling {memory_ceiling}",
            budget.output
        ));
    }
    if budget.capcalls > MAX_CONTRACT_ENTRIES as u64 {
        failures.push(format!(
            "V8: budget.capcalls {} exceeds core ceiling {MAX_CONTRACT_ENTRIES}",
            budget.capcalls
        ));
    }
    if module.header.entry_function != 0 {
        failures.push(format!(
            "V8: entry_function {} is not 0 (functions[0] must be the entry)",
            module.header.entry_function
        ));
    }
    match module.functions.first() {
        None => failures.push("V8: functions[0] entry function missing".to_string()),
        Some(entry) => {
            if entry.returns.is_empty() {
                failures.push(
                    "V8: entry function signature must declare non-empty returns".to_string(),
                );
            }
            for (index, param) in entry.params.iter().enumerate() {
                if let Err(err) = type_depth(param, &module.type_table) {
                    failures.push(format!("V8: entry param[{index}] malformed type: {err}"));
                }
            }
        }
    }
}

/// V9: recompute `module_hash` (and full evidence binding) from canonical sections.
pub(crate) fn check_v9(
    module: &ScModule,
    computed_module_hash: Option<&[u8; 32]>,
    failures: &mut Vec<String>,
) {
    let Some(expected) = computed_module_hash else {
        failures.push("V9: compute_evidence_binding failed".to_string());
        return;
    };
    if *expected != module.evidence_binding.module_hash {
        failures.push(format!(
            "V9: module_hash mismatch: computed {}, declared {}",
            hex::encode(expected),
            hex::encode(module.evidence_binding.module_hash)
        ));
    }
}
