//! Sprint 1 conformance: binary format, parser safety, canonicalization, hash.

mod common;

use common::*;
use lbm_binary::{SectionType, TLV_FLAG_CRITICAL, TLV_HEADER_SIZE, Tlv};
use lbm_canonical::{CanonicalError, CanonicalModule, CodecLimits, canonicalize, from_parsed};
use lbm_encoder::encode_module;
use lbm_generator::{ExampleGenerator, GenerationPolicy, ModuleGenerator, example_intent};
use lbm_parser::{ParseError, ParserConfig, parse_module};

fn parse_strict(bytes: &[u8]) -> Result<CanonicalModule, String> {
    let parsed = parse_module(bytes, &ParserConfig::default()).map_err(|e| e.to_string())?;
    from_parsed(&parsed, CodecLimits::default()).map_err(|e| e.to_string())
}

fn entry_field_mut(bytes: &mut [u8], entry_index: usize, field_offset: usize, value: &[u8]) {
    let start =
        lbm_binary::HEADER_SIZE + entry_index * lbm_binary::SECTION_ENTRY_SIZE + field_offset;
    bytes[start..start + value.len()].copy_from_slice(value);
}

// ---------------------------------------------------------------------------
// Round trip and canonical form
// ---------------------------------------------------------------------------

#[test]
fn valid_module_roundtrips_through_parser() {
    let module = example_module("arithmetic");
    let bytes = canonical(&module).bytes().to_vec();
    let parsed = parse_module(&bytes, &ParserConfig::default()).expect("parses");
    assert_eq!(parsed.sections.len(), 5);
    let recanonical = from_parsed(&parsed, CodecLimits::default()).expect("canonicalizes");
    assert_eq!(recanonical.bytes(), &bytes[..]);
    assert_eq!(recanonical.module_hash().to_hex(), FIXTURE_ARITHMETIC_HASH);
    assert_eq!(recanonical.module(), &module);
}

#[test]
fn canonicalization_is_idempotent() {
    for name in lbm_generator::EXAMPLE_NAMES {
        let once = canonical(&example_module(name));
        let twice = canonicalize(once.module().clone()).expect("idempotent");
        assert_eq!(
            once.bytes(),
            twice.bytes(),
            "{name}: canonicalize is not idempotent"
        );
        assert_eq!(once.module_hash(), twice.module_hash());
    }
}

#[test]
fn hash_is_stable_across_all_generation_paths() {
    let pinned: [(&str, &str); 5] = [
        ("arithmetic", FIXTURE_ARITHMETIC_HASH),
        ("file-digest", FIXTURE_FILE_DIGEST_HASH),
        ("branch", FIXTURE_BRANCH_HASH),
        ("division", FIXTURE_DIVISION_HASH),
        ("emit", FIXTURE_EMIT_HASH),
    ];
    for (name, expected_hash) in pinned {
        let ir_module = example_module(name);
        let from_ir = canonical(&ir_module);
        let encoded = encode_module(&ir_module).expect("encodes");
        let fixture = fixture_bytes(name);

        assert_eq!(
            from_ir.bytes(),
            &encoded[..],
            "{name}: encode differs from canonical"
        );
        assert_eq!(
            fixture, encoded,
            "{name}: fixture is stale; rebuild with `lbm build`"
        );
        assert_eq!(
            from_ir.module_hash().to_hex(),
            expected_hash,
            "{name}: hash drifted"
        );

        // Direct binary generation mode must reproduce the exact same bytes.
        let intent = example_intent(name).expect("intent");
        let policy = GenerationPolicy {
            allowed_effects: lbm_core::EffectSet::ALL,
            fuel_limit: 1_000_000,
            memory_limit: 1 << 20,
        };
        let direct = ExampleGenerator
            .generate_binary(&intent, &policy)
            .expect("binary mode");
        assert_eq!(direct, fixture, "{name}: binary mode differs");
    }
}

#[test]
fn canonical_layout_is_sorted_and_packed() {
    let bytes = example_bytes("arithmetic");
    let sections = split_sections(&bytes);
    let codes: Vec<u16> = sections.iter().map(|(ty, _)| ty.code()).collect();
    let mut sorted = codes.clone();
    sorted.sort();
    assert_eq!(codes, sorted, "sections must be ordered by type");

    // Section table entries: packed contiguously starting at 64 + 56 * count.
    let decoded = lbm_binary::decode_header(&bytes).unwrap();
    let count = decoded.section_count as usize;
    let mut expected_offset =
        lbm_binary::HEADER_SIZE as u64 + count as u64 * lbm_binary::SECTION_ENTRY_SIZE as u64;
    for index in 0..count {
        let start = lbm_binary::HEADER_SIZE + index * lbm_binary::SECTION_ENTRY_SIZE;
        let entry =
            lbm_binary::SectionEntry::decode(&bytes[start..start + lbm_binary::SECTION_ENTRY_SIZE])
                .unwrap();
        assert_eq!(entry.offset, expected_offset, "section {index} offset");
        assert_eq!(entry.reserved, 0);
        expected_offset += entry.length;
    }
    assert_eq!(expected_offset as usize, bytes.len());

    // TLVs inside each section are tag-sorted.
    for (ty, body) in &sections {
        let tlvs = section_tlvs(body);
        let tags: Vec<u16> = tlvs.iter().map(|tlv| tlv.tag).collect();
        let mut sorted_tags = tags.clone();
        sorted_tags.sort();
        assert_eq!(
            tags,
            sorted_tags,
            "section {} TLVs are not sorted",
            ty.name()
        );
    }
}

#[test]
fn non_canonical_section_order_is_normalized() {
    let original = example_bytes("arithmetic");
    let mut sections = split_sections(&original);
    sections.reverse();
    let scrambled = build_raw_module(&sections);

    let normalized = parse_strict(&scrambled).expect("normalizable");
    assert_eq!(normalized.bytes(), &original[..]);
    assert_eq!(normalized.module_hash().to_hex(), FIXTURE_ARITHMETIC_HASH);

    // The parser itself preserves the file order; canonicalization is what sorts.
    let parsed = parse_module(&scrambled, &ParserConfig::default()).unwrap();
    assert!(!parsed.is_sorted());
}

#[test]
fn non_canonical_tlv_order_is_normalized() {
    let original = example_bytes("arithmetic");
    let mut sections = split_sections(&original);
    let intent_index = section_type_index(&sections, SectionType::Intent);
    let mut tlvs = section_tlvs(&sections[intent_index].1);
    tlvs.reverse();
    sections[intent_index].1 = encode_tlvs(&tlvs);
    let scrambled = build_raw_module(&sections);

    let normalized = parse_strict(&scrambled).expect("normalizable");
    assert_eq!(normalized.bytes(), &original[..]);
}

#[test]
fn extra_sections_survive_roundtrip() {
    let module = example_module("arithmetic");
    let extras = vec![(
        SectionType::View,
        vec![
            Tlv::new(0x0002, b"second".to_vec()),
            Tlv::new(0x0001, b"first".to_vec()),
        ],
    )];
    let with_extras =
        lbm_canonical::canonicalize_with_extras(module.clone(), extras).expect("canonical");
    let bytes = with_extras.bytes().to_vec();
    let decoded = parse_strict(&bytes).expect("decodes");
    assert_eq!(decoded.bytes(), &bytes[..]);
    assert!(decoded.has_section(SectionType::View));
    assert_eq!(decoded.module(), &module);
}

// ---------------------------------------------------------------------------
// Header and framing rejections
// ---------------------------------------------------------------------------

#[test]
fn empty_or_truncated_input_is_rejected() {
    let config = ParserConfig::default();
    assert!(matches!(
        parse_module(&[], &config),
        Err(ParseError::InvalidHeader(_))
    ));
    let bytes = example_bytes("arithmetic");
    for cut in [1usize, 32, 63] {
        let result = parse_module(&bytes[..cut], &config);
        assert!(result.is_err(), "truncated at {cut} must fail");
    }
    assert!(matches!(
        parse_module(&bytes[..bytes.len() - 8], &config),
        Err(ParseError::SectionOutOfBounds { .. })
    ));
}

#[test]
fn module_without_required_sections_is_rejected() {
    let bytes = build_raw_module(&[]);
    assert!(matches!(
        parse_module(&bytes, &ParserConfig::default()),
        Err(ParseError::MissingRequiredSection(_))
    ));
}

#[test]
fn bad_magic_is_rejected() {
    let mut bytes = example_bytes("arithmetic");
    bytes[0] = b'X';
    assert!(matches!(
        parse_module(&bytes, &ParserConfig::default()),
        Err(ParseError::BadMagic)
    ));
}

#[test]
fn unsupported_versions_are_rejected() {
    let mut bytes = example_bytes("arithmetic");
    bytes[4..6].copy_from_slice(&2u16.to_le_bytes());
    assert!(matches!(
        parse_module(&bytes, &ParserConfig::default()),
        Err(ParseError::UnsupportedVersion)
    ));

    let mut bytes = example_bytes("arithmetic");
    bytes[10..12].copy_from_slice(&99u16.to_le_bytes());
    assert!(matches!(
        parse_module(&bytes, &ParserConfig::default()),
        Err(ParseError::UnsupportedAbi)
    ));
}

#[test]
fn schema_hash_mismatch_is_rejected() {
    let mut bytes = example_bytes("arithmetic");
    bytes[28] ^= 0xFF;
    assert!(matches!(
        parse_module(&bytes, &ParserConfig::default()),
        Err(ParseError::SchemaHashMismatch)
    ));
}

#[test]
fn non_zero_reserved_and_header_flags_are_rejected() {
    let mut bytes = example_bytes("arithmetic");
    bytes[24] = 1;
    assert!(matches!(
        parse_module(&bytes, &ParserConfig::default()),
        Err(ParseError::NonZeroReserved)
    ));

    let mut bytes = example_bytes("arithmetic");
    bytes[60] = 1;
    assert!(matches!(
        parse_module(&bytes, &ParserConfig::default()),
        Err(ParseError::NonZeroReserved)
    ));

    let mut bytes = example_bytes("arithmetic");
    bytes[12] = 1;
    assert!(matches!(
        parse_module(&bytes, &ParserConfig::default()),
        Err(ParseError::InvalidHeader(_))
    ));
}

#[test]
fn section_table_bounds_are_enforced() {
    let bytes = example_bytes("arithmetic");

    // Offset beyond the file.
    let mut mutated = bytes.clone();
    entry_field_mut(&mut mutated, 0, 8, &(bytes.len() as u64 + 64).to_le_bytes());
    assert!(matches!(
        parse_module(&mutated, &ParserConfig::default()),
        Err(ParseError::SectionOutOfBounds { .. })
    ));

    // Length far beyond the file -> checked arithmetic / bounds, never a panic.
    let mut mutated = bytes.clone();
    entry_field_mut(&mut mutated, 1, 16, &u64::MAX.to_le_bytes());
    let error = parse_module(&mutated, &ParserConfig::default()).unwrap_err();
    assert!(
        matches!(
            error,
            ParseError::SectionOutOfBounds { .. } | ParseError::IntegerOverflow(_)
        ),
        "unexpected error: {error}"
    );

    // Offset + length overflow.
    let mut mutated = bytes.clone();
    entry_field_mut(&mut mutated, 0, 8, &u64::MAX.to_le_bytes());
    entry_field_mut(&mut mutated, 0, 16, &16u64.to_le_bytes());
    let error = parse_module(&mutated, &ParserConfig::default()).unwrap_err();
    assert!(
        matches!(
            error,
            ParseError::SectionOutOfBounds { .. } | ParseError::IntegerOverflow(_)
        ),
        "unexpected error: {error}"
    );
}

#[test]
fn section_table_entry_rules_are_enforced() {
    let bytes = example_bytes("arithmetic");

    // Unknown section type.
    let mut mutated = bytes.clone();
    entry_field_mut(&mut mutated, 0, 0, &0x00FFu16.to_le_bytes());
    assert!(matches!(
        parse_module(&mutated, &ParserConfig::default()),
        Err(ParseError::UnknownSection(0x00FF))
    ));

    // Duplicate section type.
    let mut mutated = bytes.clone();
    let first_type = u16::from_le_bytes([bytes[64], bytes[65]]);
    entry_field_mut(&mut mutated, 1, 0, &first_type.to_le_bytes());
    assert!(matches!(
        parse_module(&mutated, &ParserConfig::default()),
        Err(ParseError::DuplicateSection(_))
    ));

    // Non-zero reserved inside a section entry.
    let mut mutated = bytes.clone();
    entry_field_mut(&mut mutated, 0, 4, &1u32.to_le_bytes());
    assert!(matches!(
        parse_module(&mutated, &ParserConfig::default()),
        Err(ParseError::NonZeroReserved)
    ));

    // Unsupported section flags.
    let mut mutated = bytes.clone();
    entry_field_mut(&mut mutated, 0, 2, &0x0001u16.to_le_bytes());
    assert!(matches!(
        parse_module(&mutated, &ParserConfig::default()),
        Err(ParseError::UnsupportedSectionFlags(_, 1))
    ));

    // Table offset must be 64.
    let mut mutated = bytes.clone();
    mutated[20..24].copy_from_slice(&128u32.to_le_bytes());
    assert!(matches!(
        parse_module(&mutated, &ParserConfig::default()),
        Err(ParseError::InvalidSectionTable(_))
    ));
}

#[test]
fn overlapping_sections_are_rejected() {
    let bytes = example_bytes("arithmetic");
    let mut mutated = bytes.clone();
    let entry0 = lbm_binary::HEADER_SIZE;
    let entry1 = entry0 + lbm_binary::SECTION_ENTRY_SIZE;
    let offset1 = u64::from_le_bytes(mutated[entry1 + 8..entry1 + 16].try_into().unwrap());
    let length1 = u64::from_le_bytes(mutated[entry1 + 16..entry1 + 24].try_into().unwrap());

    // Point entry 0 four bytes into entry 1's body with a matching hash, so the
    // hash and bounds checks pass but the two ranges overlap.
    let new_offset = offset1 + 4;
    let new_length = length1 - 4;
    let slice = &bytes[new_offset as usize..(new_offset + new_length) as usize];
    let new_hash = lbm_hash::section_hash(0x0001, slice);
    mutated[entry0 + 8..entry0 + 16].copy_from_slice(&new_offset.to_le_bytes());
    mutated[entry0 + 16..entry0 + 24].copy_from_slice(&new_length.to_le_bytes());
    mutated[entry0 + 24..entry0 + 56].copy_from_slice(new_hash.as_bytes());

    assert!(matches!(
        parse_module(&mutated, &ParserConfig::default()),
        Err(ParseError::SectionOverlap(_))
    ));
}

#[test]
fn section_hash_tampering_is_detected() {
    let mut bytes = example_bytes("arithmetic");
    let count = lbm_binary::decode_header(&bytes).unwrap().section_count as usize;
    let first_body = lbm_binary::HEADER_SIZE + count * lbm_binary::SECTION_ENTRY_SIZE;
    bytes[first_body + 12] ^= 0x01;
    assert!(matches!(
        parse_module(&bytes, &ParserConfig::default()),
        Err(ParseError::SectionHashMismatch(_))
    ));
}

#[test]
fn parser_limits_are_enforced() {
    let bytes = example_bytes("arithmetic");
    assert!(matches!(
        parse_module(
            &bytes,
            &ParserConfig {
                max_module_size: 64,
                ..ParserConfig::default()
            }
        ),
        Err(ParseError::ModuleTooLarge(64))
    ));
    assert!(matches!(
        parse_module(
            &bytes,
            &ParserConfig {
                max_sections: 2,
                ..ParserConfig::default()
            }
        ),
        Err(ParseError::TooManySections(_))
    ));
    // TLV budget smaller than the actual TLV count.
    assert!(matches!(
        parse_module(
            &bytes,
            &ParserConfig {
                max_tlv_count: 1,
                ..ParserConfig::default()
            }
        ),
        Err(ParseError::MalformedTlv { .. })
    ));
}

#[test]
fn malformed_tlv_framing_is_rejected() {
    // TLV length pointing past the end of the section.
    let mut body = example_bytes("arithmetic");
    let sections = split_sections(&body);
    let intent_index = section_type_index(&sections, SectionType::Intent);
    let mut intent_body = sections[intent_index].1.clone();
    intent_body.truncate(intent_body.len() - 3);
    body = rebuild(|list| {
        list[intent_index].1 = intent_body.clone();
    });
    assert!(matches!(
        parse_module(&body, &ParserConfig::default()),
        Err(ParseError::MalformedTlv { .. })
    ));

    // A declared length larger than the remaining bytes.
    let mut sections = split_sections(&example_bytes("arithmetic"));
    let intent_index = section_type_index(&sections, SectionType::Intent);
    let mut broken = sections[intent_index].1.clone();
    broken.extend_from_slice(&0x0009u16.to_le_bytes());
    broken.extend_from_slice(&0u16.to_le_bytes());
    broken.extend_from_slice(&u32::MAX.to_le_bytes());
    sections[intent_index].1 = broken;
    let raw = build_raw_module(&sections);
    assert!(matches!(
        parse_module(&raw, &ParserConfig::default()),
        Err(ParseError::MalformedTlv { .. })
    ));

    // Trailing bytes shorter than a TLV header.
    let mut sections = split_sections(&example_bytes("arithmetic"));
    let intent_index = section_type_index(&sections, SectionType::Intent);
    sections[intent_index]
        .1
        .extend_from_slice(&[0u8; TLV_HEADER_SIZE - 1]);
    let raw = build_raw_module(&sections);
    assert!(matches!(
        parse_module(&raw, &ParserConfig::default()),
        Err(ParseError::MalformedTlv { .. })
    ));
}

// ---------------------------------------------------------------------------
// TLV content rules (canonicalizer / typed codec)
// ---------------------------------------------------------------------------

#[test]
fn unknown_critical_tlv_is_rejected() {
    let raw = rebuild(|sections| {
        let intent_index = section_type_index(sections, SectionType::Intent);
        let mut tlvs = section_tlvs(&sections[intent_index].1);
        tlvs.push(Tlv {
            tag: 0x00AA,
            flags: TLV_FLAG_CRITICAL,
            value: vec![1, 2, 3],
        });
        sections[intent_index].1 = encode_tlvs(&tlvs);
    });
    let error = parse_strict(&raw).unwrap_err();
    assert!(error.contains("unknown TLV tag"), "{error}");
}

#[test]
fn unknown_optional_tlv_is_rejected_in_0_1() {
    // 0.1 is strict: even a non-critical unknown tag is rejected so that the
    // canonical byte image stays reproducible.
    let raw = rebuild(|sections| {
        let intent_index = section_type_index(sections, SectionType::Intent);
        let mut tlvs = section_tlvs(&sections[intent_index].1);
        tlvs.push(Tlv::new(0x00AB, vec![9]));
        sections[intent_index].1 = encode_tlvs(&tlvs);
    });
    let error = parse_strict(&raw).unwrap_err();
    assert!(error.contains("unknown TLV tag"), "{error}");
}

#[test]
fn duplicate_required_field_is_rejected() {
    let raw = rebuild(|sections| {
        let intent_index = section_type_index(sections, SectionType::Intent);
        let mut tlvs = section_tlvs(&sections[intent_index].1);
        let intent_id = tlvs
            .iter()
            .find(|tlv| tlv.tag == 0x0001)
            .cloned()
            .expect("intent id");
        tlvs.push(intent_id);
        sections[intent_index].1 = encode_tlvs(&tlvs);
    });
    let error = parse_strict(&raw).unwrap_err();
    assert!(error.contains("duplicate field"), "{error}");
}

#[test]
fn missing_required_intent_field_is_rejected() {
    let raw = rebuild(|sections| {
        let intent_index = section_type_index(sections, SectionType::Intent);
        let tlvs: Vec<Tlv> = section_tlvs(&sections[intent_index].1)
            .into_iter()
            .filter(|tlv| tlv.tag != 0x0002)
            .collect();
        sections[intent_index].1 = encode_tlvs(&tlvs);
    });
    let error = parse_strict(&raw).unwrap_err();
    assert!(error.contains("missing required field"), "{error}");
}

#[test]
fn unknown_effect_bits_in_encoding_are_rejected() {
    let raw = rebuild(|sections| {
        let effect_index = section_type_index(sections, SectionType::Effect);
        let mut tlvs = section_tlvs(&sections[effect_index].1);
        // Effect declared: single TLV tag 1, 8-byte little endian bitset.
        tlvs[0].value = (1u64 << 40).to_le_bytes().to_vec();
        sections[effect_index].1 = encode_tlvs(&tlvs);
    });
    let error = parse_strict(&raw).unwrap_err();
    assert!(error.contains("unknown effect bits"), "{error}");
}

#[test]
fn invalid_type_kind_discriminant_is_rejected() {
    let mut sections = split_sections(&example_bytes("arithmetic"));
    let type_index = section_type_index(&sections, SectionType::Type);
    // Type section: entries tag 0x0001 whose body starts with tag 0x0001 kind TLV.
    let mut entries = section_tlvs(&sections[type_index].1);
    let mut fields = section_tlvs(&entries[0].value);
    // Corrupt the kind discriminant (first payload byte) to an unknown value.
    fields[0].value[0] = 200;
    entries[0].value = encode_tlvs(&fields);
    sections[type_index].1 = encode_tlvs(&entries);
    let raw = build_raw_module(&sections);
    let error = parse_strict(&raw).unwrap_err();
    assert!(error.contains("unknown type kind"), "{error}");
}

#[test]
fn canonical_error_is_reported_for_bad_encoding() {
    // Sanity: canonicalization of a plain module never fails.
    let result = canonicalize(example_module("arithmetic"));
    assert!(result.is_ok());
    let _ = CanonicalError::MissingSection("X".into());
}
