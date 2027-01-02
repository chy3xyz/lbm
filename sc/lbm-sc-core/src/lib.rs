//! `lbm-sc-core`: core types, canonical encoding and fail-closed decoding for
//! the LBM 0.2 Semantic Contract binary format (`LBM02SC`, ABI 2).
//!
//! This crate is additive to the frozen LBM 0.1 protocol (`LBM0`, ABI 1) and
//! never accepts or rewrites 0.1 binaries. Every decoder fails closed on
//! unknown tags, invalid booleans, length overflows, trailing bytes, excessive
//! recursion depth, or evidence binding mismatches.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod contract;
mod input;
mod module;
mod reader;
mod types;
mod value;

pub use contract::{canonical_contract_bytes, hex_hash, semantic_contract_hash, sha256_domain};
pub use input::{
    EntrySignature, entry_signature, input_template, input_template_json, parse_typed_inputs,
    type_expression,
};
pub use module::{
    compute_evidence_binding, decode_module, decode_module_with_binding, decode_sections,
    encode_module, encode_module_with_binding, encode_sections,
};
pub use types::{
    ABI_VERSION, AuthorityEntry, EvidenceBinding, FORMAT_VERSION, HarmonyConstraint,
    HarmonyEvidence, HarmonyStatus, MAGIC, MAX_ARRAY_LEN, MAX_BLOCKS, MAX_BYTES_LEN,
    MAX_CONSTANT_BYTES, MAX_CONTRACT_ENTRIES, MAX_DEPTH, MAX_FUNCTIONS, MAX_INSTRUCTIONS,
    MAX_LOCAL_SLOTS, MAX_SECTION_BYTES, MAX_TYPE_COUNT, MAX_VALUE_BYTES, ProvenanceEntry,
    SECTION_BUDGET, SECTION_CONSTANT_POOL, SECTION_EFFECTS, SECTION_EVIDENCE_BINDING,
    SECTION_FUNCTIONS, SECTION_HEADER, SECTION_SEMANTIC_CONTRACT, SECTION_TYPE_TABLE, ScBlock,
    ScBudget, ScCapabilityGrant, ScEffectTable, ScError, ScFunction, ScHash, ScHeader, ScInstr,
    ScModule, ScOp, ScSpan, ScTrap, ScType, ScValue, SemanticContract, SemanticDomain,
    SemanticTypeEntry, TypeDescriptor,
};
pub use value::{
    canonical_eq_values, decode_value_exact, descriptor_depth, digest_outputs, encode_value,
    type_depth, value_encoded_len, value_hash, value_matches_type,
};

#[cfg(test)]
mod tests;
