//! Shared helpers for the conformance suite.

#![allow(dead_code)]

use std::path::PathBuf;

use lbm_binary::{
    HEADER_SIZE, Header, SECTION_ENTRY_SIZE, SectionEntry, SectionType, Tlv, encode_header,
    parse_tlv_list, write_tlv,
};
use lbm_canonical::{CanonicalModule, CodecLimits, canonicalize, from_parsed};
use lbm_generator::{ExampleGenerator, GenerationPolicy, ModuleGenerator, example_intent};
use lbm_hash::section_hash;
use lbm_ir::Module;
use lbm_parser::{ParserConfig, parse_module};
use lbm_verifier::{VerifiedModule, VerifyPolicy};

pub const FIXTURE_ARITHMETIC_HASH: &str =
    "5fbdceb9734dd2d4131295f0b46efccd1d17555efd356da9ee813f1de9ae8e5e";
pub const FIXTURE_FILE_DIGEST_HASH: &str =
    "0de0111392e2138679e6946ed07906d5f4f368c1354c1cbbde649cc3a5622b37";
pub const FIXTURE_BRANCH_HASH: &str =
    "1c4ae009c6c1f2f41edb5a4a245e0b8f14c323f9fd7e3838032cc79ef5cf026d";
pub const FIXTURE_DIVISION_HASH: &str =
    "66300b71893bfd52184c9470e577213bda45f7fadecd1da1d55a9f6e4069bfa5";
pub const FIXTURE_EMIT_HASH: &str =
    "b59d3be10e44141831dc2837a5d81988ba173126925dd5a375c48fa77633eb6b";

pub fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests/suite has a parent")
        .join("fixtures")
}

pub fn fixture_bytes(name: &str) -> Vec<u8> {
    let path = fixtures_dir().join(format!("{name}.lbm"));
    std::fs::read(&path).unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

pub fn example_module(name: &str) -> Module {
    let intent = example_intent(name).expect("known example");
    let policy = GenerationPolicy {
        allowed_effects: lbm_core::EffectSet::ALL,
        fuel_limit: 1_000_000,
        memory_limit: 1 << 20,
    };
    ExampleGenerator
        .generate_ir(&intent, &policy)
        .expect("example generates")
}

pub fn canonical(module: &Module) -> CanonicalModule {
    canonicalize(module.clone()).expect("module canonicalizes")
}

pub fn parse(bytes: &[u8]) -> Result<CanonicalModule, lbm_canonical::CanonicalError> {
    let parsed = parse_module(bytes, &ParserConfig::default()).expect("structural parse");
    from_parsed(&parsed, CodecLimits::default())
}

pub fn verify_with(
    module: &Module,
    policy: &VerifyPolicy,
) -> Result<VerifiedModule, lbm_verifier::VerificationError> {
    let canonical = canonical(module);
    lbm_verifier::verify(&canonical, policy)
}

pub fn verify_default(module: &Module) -> VerifiedModule {
    verify_with(module, &VerifyPolicy::default())
        .expect("module is accepted under pure default policy")
}

// ---------------------------------------------------------------------------
// Raw binary construction
// ---------------------------------------------------------------------------

/// Split a canonical binary into `(section_type, body)` pairs.
pub fn split_sections(bytes: &[u8]) -> Vec<(SectionType, Vec<u8>)> {
    let decoded = lbm_binary::decode_header(bytes).expect("header");
    let mut out = Vec::new();
    for index in 0..decoded.section_count as usize {
        let start = HEADER_SIZE + index * SECTION_ENTRY_SIZE;
        let entry = SectionEntry::decode(&bytes[start..start + SECTION_ENTRY_SIZE]).expect("entry");
        let offset = entry.offset as usize;
        let length = entry.length as usize;
        out.push((
            SectionType::from_code(entry.section_type).expect("known section"),
            bytes[offset..offset + length].to_vec(),
        ));
    }
    out
}

/// Assemble a structurally valid (though not necessarily canonical) module from
/// raw section bodies, with correct offsets and section hashes.
pub fn build_raw_module(sections: &[(SectionType, Vec<u8>)]) -> Vec<u8> {
    let header = Header::default();
    let table_offset = HEADER_SIZE as u64;
    let mut cursor = table_offset + (sections.len() as u64) * (SECTION_ENTRY_SIZE as u64);
    let mut entries = Vec::new();
    for (section_type, body) in sections {
        entries.push(SectionEntry::new(
            section_type.code(),
            0,
            cursor,
            body.len() as u64,
            section_hash(section_type.code(), body),
        ));
        cursor += body.len() as u64;
    }
    let mut bytes = Vec::new();
    bytes.extend_from_slice(
        &encode_header(&header, sections.len() as u32, table_offset).expect("header encoding"),
    );
    for entry in &entries {
        bytes.extend_from_slice(&entry.encode());
    }
    for (_, body) in sections {
        bytes.extend_from_slice(body);
    }
    bytes
}

pub fn rebuild(mutate: impl FnOnce(&mut Vec<(SectionType, Vec<u8>)>)) -> Vec<u8> {
    let mut sections = split_sections(&example_bytes("arithmetic"));
    mutate(&mut sections);
    build_raw_module(&sections)
}

pub fn example_bytes(name: &str) -> Vec<u8> {
    canonical(&example_module(name)).bytes().to_vec()
}

/// Decode a section body into top-level TLVs.
pub fn section_tlvs(body: &[u8]) -> Vec<Tlv> {
    let mut counter = 0;
    parse_tlv_list(body, 10_000, &mut counter).expect("tlv list")
}

pub fn encode_tlvs(tlvs: &[Tlv]) -> Vec<u8> {
    let mut out = Vec::new();
    for tlv in tlvs {
        write_tlv(&mut out, tlv.tag, tlv.flags, &tlv.value).expect("tlv write");
    }
    out
}

pub fn section_type_index(sections: &[(SectionType, Vec<u8>)], wanted: SectionType) -> usize {
    sections
        .iter()
        .position(|(section_type, _)| *section_type == wanted)
        .expect("section present")
}
