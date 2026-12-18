//! Interoperability conformance: dual-mode generation convergence, pinned
//! fixture hashes, signature envelopes, forged-evidence rejection and
//! HumanView traceability.

mod common;

use common::*;
use lbm_canonical::{CodecLimits, canonicalize, from_parsed, semantic_eq};
use lbm_capability::DenyAllHost;
use lbm_core::{EffectSet, FunctionId, Hash256, ValueId};
use lbm_evidence::{
    ExecutionEvidence, SignatureEnvelope, VerificationCertificate, evidence_digest,
    signing_key_from_seed,
};
use lbm_generator::{
    EXAMPLE_NAMES, ExampleGenerator, GenerationPolicy, ModuleGenerator, example_intent,
};
use lbm_interpreter::{ExecutionConfig, Value};
use lbm_parser::{ParserConfig, parse_module};
use lbm_runtime::Runtime;
use lbm_verifier::{VerifyPolicy, verify};

fn generation_policy() -> GenerationPolicy {
    GenerationPolicy {
        allowed_effects: EffectSet::ALL,
        fuel_limit: 1_000_000,
        memory_limit: 1 << 20,
    }
}

// ---------------------------------------------------------------------------
// Dual-mode generation
// ---------------------------------------------------------------------------

#[test]
fn dual_mode_generation_converges_on_one_canonical_form() {
    for name in EXAMPLE_NAMES {
        let intent = example_intent(name).expect("intent");
        let policy = generation_policy();

        // Mode A: IR generation -> canonicalizer.
        let ir_module = ExampleGenerator
            .generate_ir(&intent, &policy)
            .expect("IR mode");
        let from_ir = canonicalize(ir_module).expect("canonicalize IR path");

        // Mode B: direct binary generation -> parser -> canonicalizer.
        let binary = ExampleGenerator
            .generate_binary(&intent, &policy)
            .expect("binary mode");
        let parsed = parse_module(&binary, &ParserConfig::default()).expect("parses");
        let from_binary =
            from_parsed(&parsed, CodecLimits::default()).expect("canonicalize binary path");

        assert!(
            semantic_eq(from_ir.module(), from_binary.module()),
            "{name}: modes produced semantically different modules"
        );
        assert_eq!(
            from_ir.bytes(),
            from_binary.bytes(),
            "{name}: canonical byte images differ"
        );
        assert_eq!(
            from_ir.module_hash(),
            from_binary.module_hash(),
            "{name}: module hashes differ"
        );

        // Both paths hit the same verifier with the same verdict.
        let verify_policy = lbm_sdk::example_policy(name);
        let verdict_ir = verify(&from_ir, &verify_policy).is_ok();
        let verdict_binary = verify(&from_binary, &verify_policy).is_ok();
        assert_eq!(verdict_ir, verdict_binary, "{name}: verifier disagreed");
        assert!(verdict_ir, "{name}: example should verify under its policy");
    }
}

#[test]
fn generated_binary_is_byte_identical_to_the_fixture() {
    for name in EXAMPLE_NAMES {
        let intent = example_intent(name).expect("intent");
        let generated = ExampleGenerator
            .generate_binary(&intent, &generation_policy())
            .expect("binary mode");
        assert_eq!(generated, fixture_bytes(name), "{name}: fixture mismatch");
    }
}

// ---------------------------------------------------------------------------
// Pinned vectors and tamper detection
// ---------------------------------------------------------------------------

#[test]
fn fixture_hashes_are_pinned_across_processes() {
    let pinned: [(&str, &str); 5] = [
        ("arithmetic", FIXTURE_ARITHMETIC_HASH),
        ("file-digest", FIXTURE_FILE_DIGEST_HASH),
        ("branch", FIXTURE_BRANCH_HASH),
        ("division", FIXTURE_DIVISION_HASH),
        ("emit", FIXTURE_EMIT_HASH),
    ];
    for (name, expected) in pinned {
        let bytes = fixture_bytes(name);
        let decoded = lbm_sdk::decode_module(&bytes).expect("fixture decodes");
        assert_eq!(decoded.module_hash().to_hex(), expected);
        assert_eq!(
            decoded.bytes(),
            &bytes[..],
            "{name}: fixture is not canonical"
        );
        // Re-encoding a decoded fixture reproduces the exact bytes.
        assert_eq!(lbm_sdk::encode_module(decoded.module()).unwrap(), bytes);
    }
}

#[test]
fn tampered_binary_is_rejected_before_verification() {
    let mut bytes = fixture_bytes("arithmetic");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let error = lbm_sdk::decode_module(&bytes).expect_err("tampering must be detected");
    let message = error.to_string();
    assert!(
        message.contains("hash mismatch") || message.contains("malformed"),
        "unexpected error: {message}"
    );
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

#[test]
fn signature_proves_origin_and_integrity_but_not_safety() {
    let key = signing_key_from_seed([7u8; 32]);
    let verifying_key = key.verifying_key();
    let module = canonical(&example_module("arithmetic"));

    let envelope = SignatureEnvelope::sign(&key, &module, "ci@lbm.example", "cert-001");
    assert!(envelope.verify(&verifying_key, &module));

    // Another valid module: hash differs, signature no longer verifies.
    let other = canonical(&example_module("branch"));
    assert!(!envelope.verify(&verifying_key, &other));

    // Tampered signature bytes fail.
    let mut tampered_signature = envelope.clone();
    tampered_signature.signature[0] ^= 0xFF;
    assert!(!tampered_signature.verify(&verifying_key, &module));

    // Tampered hash field fails.
    let mut tampered_hash = envelope.clone();
    tampered_hash.module_hash = Hash256::ZERO;
    assert!(!tampered_hash.verify(&verifying_key, &module));

    // Wire round-trip preserves everything.
    let wire = envelope.encode().expect("encode envelope");
    let decoded = SignatureEnvelope::decode(&wire).expect("decode envelope");
    assert_eq!(decoded, envelope);
    assert!(decoded.verify(&verifying_key, &module));

    // A different key must not verify the signature.
    let stranger = signing_key_from_seed([9u8; 32]).verifying_key();
    assert!(!envelope.verify(&stranger, &module));
}

// ---------------------------------------------------------------------------
// Independent verification vs. self-supplied evidence
// ---------------------------------------------------------------------------

#[test]
fn verifier_rejects_module_that_ships_its_own_proof() {
    // A module can carry an EVIDENCE section that claims anything it wants.
    let module = example_module("file-digest");
    let extras = vec![(
        lbm_binary::SectionType::Evidence,
        vec![lbm_binary::Tlv::new(
            0x0001,
            b"{\"result\":\"PASS\",\"effects\":\"none\",\"tests\":\"all green\"}".to_vec(),
        )],
    )];
    let with_evidence = lbm_canonical::canonicalize_with_extras(module, extras)
        .expect("canonicalizes with evidence");

    // Under the pure default policy the module is still rejected: the verifier
    // ignores self-supplied evidence and inspects the actual instructions.
    let error = verify(&with_evidence, &VerifyPolicy::default())
        .expect_err("self-supplied evidence must not grant acceptance");
    assert!(!error.report.accepted());
    let codes: Vec<_> = error.report.diagnostics.iter().map(|d| d.code).collect();
    assert!(codes.contains(&lbm_core::DiagCode::EffectNotAllowed));
}

#[test]
fn forged_certificate_cannot_override_the_verifier() {
    let module = canonical(&example_module("file-digest"));
    let rejection = verify(&module, &VerifyPolicy::default()).expect_err("rejected");
    assert!(!rejection.report.accepted());

    // Forge an "accepted" report for the same module hash.
    let mut forged = rejection.report.clone();
    forged.syntax_valid = true;
    forged.type_valid = true;
    forged.control_flow_valid = true;
    forged.effect_valid = true;
    forged.capability_valid = true;
    forged.resource_valid = true;
    forged.diagnostics.clear();
    let certificate = VerificationCertificate::from_report(&forged);
    assert!(certificate.accepted);

    // The verifier never consumes certificates: re-running it still rejects.
    let again = verify(&module, &VerifyPolicy::default());
    assert!(
        again.is_err(),
        "forged certificate must not change the verdict"
    );
}

// ---------------------------------------------------------------------------
// Evidence objects
// ---------------------------------------------------------------------------

#[test]
fn verification_certificate_matches_verified_module() {
    let verified = verify_default(&example_module("arithmetic"));
    let certificate = VerificationCertificate::from_verified(&verified);
    assert!(certificate.accepted);
    assert_eq!(certificate.module_hash, verified.module_hash());
    assert_eq!(certificate.policy_hash, verified.policy_hash());
    assert_eq!(certificate.checks_performed.len(), 6);
    assert_eq!(certificate.diagnostics_count, 0);
    assert!(
        certificate
            .verifier_version
            .starts_with("lbm-verifier/0.1.0")
    );
}

#[test]
fn execution_evidence_digest_is_deterministic() {
    let first = ExecutionEvidence::new(
        Hash256::from_bytes([1u8; 32]),
        Hash256::from_bytes([2u8; 32]),
        "RETURNED",
        10,
        20,
        Hash256::from_bytes([3u8; 32]),
        1,
        0,
    );
    let mut second = first.clone();
    assert_eq!(evidence_digest(&first), evidence_digest(&second));
    second.fuel_consumed = 11;
    assert_ne!(evidence_digest(&first), evidence_digest(&second));
}

// ---------------------------------------------------------------------------
// HumanView traceability
// ---------------------------------------------------------------------------

#[test]
fn humanview_is_traceable_to_ir_nodes() {
    let module = canonical(&example_module("arithmetic"));
    let verified = verify(&module, &VerifyPolicy::default()).expect("verifies");
    let view = lbm_humanview::generate(&module, Some(verified.report()));

    assert!(view.matches_module(&module));
    let other = canonical(&example_module("branch"));
    assert!(!view.matches_module(&other));

    let text = view.render_text();
    for needle in [
        "CONST.U64",
        "ADD.U64",
        "MUL.U64",
        "RETURN v3",
        "b0",
        FIXTURE_ARITHMETIC_HASH,
        "accepted=true",
    ] {
        assert!(
            text.contains(needle),
            "HumanView is missing {needle:?}:\n{text}"
        );
    }
    assert_eq!(view.summary.functions, 1);
    assert_eq!(view.summary.blocks, 1);
    assert_eq!(view.summary.instructions, 3);
    assert_eq!(view.functions[0].blocks[0].instructions.len(), 3);
    assert_eq!(view.functions[0].blocks[0].terminator, "RETURN v3");

    let json = view.to_json();
    assert!(json.contains(FIXTURE_ARITHMETIC_HASH));
    assert!(json.contains("\"instructions\""));
}

#[test]
fn humanview_maps_capability_usage_to_ir_locations() {
    let module = canonical(&example_module("file-digest"));
    let verified =
        lbm_sdk::verify(&module, &lbm_sdk::example_policy("file-digest")).expect("verifies");
    let view = lbm_humanview::generate(&module, Some(verified.report()));
    assert_eq!(view.capability_map.len(), 1);
    let capability = &view.capability_map[0];
    assert_eq!(capability.capability_id, "cap-read-example");
    assert_eq!(capability.operation, "FILE_READ");
    assert_eq!(capability.index, 0);
    assert_eq!(capability.referenced_by, vec!["f0/b0/i1".to_string()]);

    let text = view.render_text();
    assert!(text.contains("FS_READ"));
    assert!(text.contains("cap-read-example"));
    assert!(text.contains("f0/b0/i1"));
}

#[test]
fn humanview_of_rejected_module_reports_diagnostics() {
    let module = canonical(&example_module("file-digest"));
    let rejection = verify(&module, &VerifyPolicy::default()).expect_err("rejected");
    let view = lbm_humanview::generate(&module, Some(&rejection.report));
    assert!(view.matches_module(&module));
    let verification = view.verification.expect("verification view present");
    assert!(!verification.accepted);
    assert!(!view.functions.is_empty());
    assert!(!verification.diagnostics.is_empty());
}

// ---------------------------------------------------------------------------
// End-to-end pipeline on decoded bytes
// ---------------------------------------------------------------------------

#[test]
fn full_pipeline_from_untrusted_bytes_to_execution() {
    let bytes = fixture_bytes("arithmetic");
    let module = lbm_sdk::decode_module(&bytes).expect("decode");
    let verified = lbm_sdk::verify(&module, &VerifyPolicy::default()).expect("verify");
    let runtime = Runtime::new(ExecutionConfig::default());
    let outcome = runtime.run(&verified, &mut DenyAllHost).expect("run");
    assert!(outcome.result.succeeded());
    assert_eq!(outcome.result.outputs, vec![Value::U64(2_097_152)]);
    assert_eq!(
        outcome.evidence.module_hash.to_hex(),
        FIXTURE_ARITHMETIC_HASH
    );

    // The verified token exposes the function table and module identity.
    let ir = verified.module().module();
    assert_eq!(ir.functions[0].id, FunctionId(0));
    assert_eq!(
        ir.functions[0].blocks[0].instructions[2].result,
        Some(ValueId(3))
    );
}
