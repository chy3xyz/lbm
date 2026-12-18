//! Full lifecycle tour: model plan -> IR -> verify -> descriptive proof ->
//! registry -> signed capsule exchange -> WASM translation.
//!
//! Run with: `cargo run -p lbm-sdk --example lifecycle`
//!
//! Every step keeps the core principle intact: the model only proposes, the
//! verifier decides, proofs are descriptive, the registry re-verifies on
//! instantiation, the capsule receiver re-verifies under its own policy, and
//! WASM bytes are derived only from a `VerifiedModule`.

use std::fs;

use lbm_sdk::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Model-driven generation of a bounded loop (sum 1..=n), lowered
    //    mechanically and then verified independently.
    let sum_intent = IntentContract {
        intent_id: "intent.sum".into(),
        goal: "sum 1..=n with a bounded loop".into(),
        input_contract: "one u64 n".into(),
        output_contract: "one u64 sum".into(),
        policy_hash: None,
    };
    let generator = ModelGenerator::new(RuleModel);
    let raw_sum = generator.generate_ir(&sum_intent, &GenerationPolicy::default())?;
    let sum_module = canonicalize(raw_sum)?;
    let sum_verified = verify(&sum_module, &VerifyPolicy::default())?;
    println!(
        "model->verify : plan lowered to {} ({} bytes), accepted",
        sum_module.module().header.module_id.0,
        sum_module.bytes().len()
    );

    // 1b. Descriptive proof: the bounded loop cannot trap for n in 0..=7
    //     (a header with bound 8 accepts 8 entries: n + 1 visits).
    let proof = prove(
        &sum_verified,
        FunctionId(0),
        &Property::NoTrap,
        &BoundedDomain::new(7),
    )?;
    match proof {
        ProofResult::Proved(record) => {
            record.verify(&sum_verified, FunctionId(0))?;
            println!(
                "proof         : {:?} proved ({}), record digest {} re-checked",
                record.property,
                match &record.method {
                    ProofMethod::StaticInterval { blocks } => format!("static/{blocks} blocks"),
                    ProofMethod::BoundedEnumeration { domain, cases } => {
                        format!("bounded/{cases} cases up to {}", domain.max_u64)
                    }
                },
                &record.digest[..12]
            );
        }
        other => println!("proof         : unexpected result {other:?}"),
    }

    // 2. Built-in asynchronous arithmetic example: static proof and record
    //    re-check without enumerating inputs.
    let arithmetic = build_example("arithmetic")?;
    let arithmetic_verified = verify(&arithmetic, &example_policy("arithmetic"))?;
    let constant_proof = prove(
        &arithmetic_verified,
        FunctionId(0),
        &Property::ReturnsConstant(vec![2_097_152]),
        &BoundedDomain::new(0),
    )?;
    let ProofResult::Proved(record) = constant_proof else {
        return Err("arithmetic constant proof should be proved statically".into());
    };
    record.verify(&arithmetic_verified, FunctionId(0))?;
    println!(
        "static proof  : arithmetic returns 2097152, digest {} re-checked",
        &record.digest[..12]
    );

    // 3. Registry: content-addressed storage, audit records, persistence and
    //    fresh verification on instantiation under the caller's policy.
    let mut registry = Registry::new();
    let registration = registry.register("arithmetic", &arithmetic, &VerifyPolicy::default())?;
    let dir = std::env::temp_dir().join(format!("lbm-sdk-lifecycle-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    registry.save_to_dir(&dir)?;
    let mut reloaded = Registry::load_from_dir(&dir)?;
    let instantiated = reloaded.instantiate(&registration.module_hash, &VerifyPolicy::default())?;
    let _ = fs::remove_dir_all(&dir);
    println!(
        "registry      : {} registered (new={}), reloaded from disk, instantiated under fresh policy (hash {})",
        &registration.module_hash.to_hex()[..12],
        registration.newly_registered,
        &instantiated.module_hash().to_hex()[..12]
    );

    // 4. SCP: build a capsule, sign it detached, round-trip the bytes, accept
    //    under a receiver policy that demands and checks the signature.
    let mut capsule = Capsule::new();
    capsule.add_module("arithmetic", &arithmetic)?;
    capsule.add_capability_request(ScpCapabilityRequest {
        capability_id: "cap.example".into(),
        resource_id: "res.report".into(),
        operation: "FILE_READ".into(),
        scope: "/reports".into(),
        justification: "illustrative request; carries no authority".into(),
    })?;
    let signing_key = signing_key_from_seed([7u8; 32]);
    let signature = capsule.sign(&signing_key, "sender.example")?;
    let wire = capsule.encode()?;
    let received = Capsule::decode(&wire)?;
    let receiver_policy = ReceivePolicy {
        verify: VerifyPolicy::default(),
        trusted_signer: Some(("sender.example".into(), signing_key.verifying_key())),
        ..ReceivePolicy::default()
    };
    let accepted = received.accept(&receiver_policy, Some(&signature))?;
    println!(
        "capsule       : {} bytes, id {}, signature_checked={}, modules={}, requests={} (requests grant nothing)",
        wire.len(),
        &accepted.capsule_id().to_hex()[..12],
        accepted.signature_checked(),
        accepted.modules().len(),
        accepted.capability_requests().len()
    );

    let plain_policy = ReceivePolicy::default();
    let composed = accepted.compose(&["arithmetic"], &plain_policy, None)?;
    println!(
        "compose       : fresh capsule {} re-verified (different id: {})",
        &composed.capsule_id().to_hex()[..12],
        composed.capsule_id() != accepted.capsule_id()
    );

    // 5. WASM backend: translate the verified arithmetic function and check
    //    the standalone module header.
    let wasm = emit_wasm(&arithmetic_verified, FunctionId(0))?;
    println!(
        "wasm          : {} bytes, magic ok={}",
        wasm.len(),
        wasm.starts_with(b"\0asm")
    );

    Ok(())
}
