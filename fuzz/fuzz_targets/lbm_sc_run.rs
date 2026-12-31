#![no_main]
//! LBM 0.2 Semantic Contract (`LBM02SC` / ABI 2) deterministic interpreter boundary.
//!
//! Arbitrary bytes are decoded and independently verified before execution;
//! `run` is only ever called with a `VerifiedModule` token. The target asserts
//! that well-typed synthesized inputs never panic, that status, evidence and
//! metering are deterministic, and that the evidence digest matches the
//! canonical evidence record.

use libfuzzer_sys::fuzz_target;

use lbm_sc_core::{
    MAX_DEPTH, ScType, ScValue, TypeDescriptor, decode_module, digest_outputs, semantic_contract_hash,
};
use lbm_sc_runtime::{DenyAllHost, RunStatus, evidence_digest, run};
use lbm_sc_verifier::{VerifyPolicy, verify};

fn byte_word(data: &[u8], offset: usize) -> u64 {
    let mut word = 0u64;
    for i in 0..8 {
        word = (word << 8) | u64::from(data[(offset + i) % data.len().max(1)]);
    }
    word
}

/// Synthesize a well-typed value of `ty` from `data`, bounded by depth and
/// array length so that verification does not get bypassed by huge inputs.
fn synthesize(
    ty: &ScType,
    table: &[TypeDescriptor],
    data: &[u8],
    depth: usize,
    seed: usize,
) -> Option<ScValue> {
    if depth > MAX_DEPTH {
        return None;
    }
    let word = byte_word(data, seed);
    match ty {
        ScType::Unit => Some(ScValue::Unit),
        ScType::Bool => Some(ScValue::Bool(word & 1 == 1)),
        ScType::U64 => Some(ScValue::U64(word)),
        ScType::Bytes => {
            let len = ((word as usize) % 16) + 1;
            let bytes: Vec<u8> = (0..len)
                .map(|i| data[(seed + i) % data.len().max(1)])
                .collect();
            Some(ScValue::Bytes(bytes))
        }
        ScType::Hash256 => {
            let mut hash = [0u8; 32];
            for (i, byte) in hash.iter_mut().enumerate() {
                *byte = data[(seed + i) % data.len().max(1)];
            }
            Some(ScValue::Hash256(hash))
        }
        ScType::Tuple(elements) => {
            let mut values = Vec::with_capacity(elements.len());
            for (i, element) in elements.iter().enumerate() {
                values.push(synthesize(element, table, data, depth + 1, seed + i + 1)?);
            }
            Some(ScValue::Tuple(values))
        }
        ScType::Array(element, len) => {
            let elem_index = table.iter().position(|desc| {
                matches!(desc, TypeDescriptor::Alias { ty, .. } if ty == element.as_ref())
            })? as u32;
            let len = (*len).min(4);
            let mut values = Vec::with_capacity(len as usize);
            for i in 0..len {
                values.push(synthesize(
                    element,
                    table,
                    data,
                    depth + 1,
                    seed + (i as usize) + 1,
                )?);
            }
            Some(ScValue::Array(elem_index, values))
        }
        ScType::Struct(index) => {
            let Some(TypeDescriptor::Struct { fields, .. }) = table.get(*index as usize) else {
                return None;
            };
            let mut values = Vec::with_capacity(fields.len());
            for (i, (_, field_ty)) in fields.iter().enumerate() {
                values.push(synthesize(
                    field_ty,
                    table,
                    data,
                    depth + 1,
                    seed + i + 1,
                )?);
            }
            Some(ScValue::Struct(*index, values))
        }
        ScType::Enum(index) => {
            let Some(TypeDescriptor::Enum { variants, .. }) = table.get(*index as usize) else {
                return None;
            };
            let variant = (word as usize) % variants.len();
            let (_, payload_ty) = &variants[variant];
            let payload = match payload_ty {
                Some(ty) => Some(Box::new(synthesize(
                    ty,
                    table,
                    data,
                    depth + 1,
                    seed + 1,
                )?)),
                None => None,
            };
            Some(ScValue::Enum(*index, variant as u32, payload))
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(module) = decode_module(data) else {
        return;
    };
    let policy = VerifyPolicy::default();
    let Ok(verified) = verify(data, &policy) else {
        return;
    };
    assert!(verified.report().accepted, "verified token must be accepted");

    let entry = &module.functions[module.header.entry_function as usize];
    let mut inputs = Vec::with_capacity(entry.params.len());
    for (i, ty) in entry.params.iter().enumerate() {
        if let Some(value) = synthesize(ty, &module.type_table, data, 0, i * 8) {
            inputs.push(value);
        }
    }
    if inputs.len() != entry.params.len() {
        return;
    }

    let policy_hash = [0u8; 32];
    let first = run(&verified, &inputs, &mut DenyAllHost, policy_hash);
    let again = run(&verified, &inputs, &mut DenyAllHost, policy_hash);
    assert_eq!(first, again, "0.2 interpreter must be deterministic");
    assert_eq!(first.evidence.abi_version, 2);
    assert_eq!(first.evidence.module_hash, module.evidence_binding.module_hash);
    assert_eq!(
        first.evidence.semantic_contract_hash,
        module.evidence_binding.semantic_contract_hash
    );
    assert_eq!(
        first.evidence.semantic_contract_hash,
        semantic_contract_hash(&module.contract).expect("verified contract canonical")
    );
    assert_eq!(first.evidence.policy_hash, policy_hash);
    assert_eq!(first.evidence.timestamp, 0);
    assert_eq!(first.evidence.fuel_consumed, first.result.fuel_consumed);
    assert_eq!(first.evidence.memory_peak, first.result.memory_peak);
    assert_eq!(first.evidence.outputs_count, first.result.outputs.len() as u64);
    assert_eq!(
        first.evidence.outputs_digest,
        digest_outputs(&first.result.outputs, &module.type_table)
            .expect("verified outputs canonical")
    );
    assert_eq!(evidence_digest(&first.evidence), evidence_digest(&again.evidence));
    match first.result.status {
        RunStatus::Returned => assert_eq!(first.evidence.status, "RETURNED"),
        RunStatus::Trapped(trap) => {
            assert_eq!(first.evidence.status, format!("TRAPPED({})", trap.code()));
            assert!(first.result.outputs.is_empty(), "trapped run emits no outputs");
        }
    }
});
