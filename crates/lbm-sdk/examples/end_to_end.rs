//! End-to-end tour of the LBM 0.1 SDK.
//!
//! Run with: `cargo run -p lbm-sdk --example end_to_end`
//!
//! Demonstrates the full pipeline under the core principle: a generator (the
//! AI side) can produce either IR or raw bytes, but only the independent
//! verifier can turn a module into something executable, and every external
//! action is mediated by a host.

use lbm_sdk::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Dual-mode generation: IR mode and direct binary mode must converge on
    //    exactly the same canonical bytes.
    let intent = example_intent("arithmetic")?;
    let gen_policy = GenerationPolicy::default();
    let generator = ExampleGenerator;
    let module_ir = generator.generate_ir(&intent, &gen_policy)?;
    let bytes_from_ir = encode_module(&module_ir)?;
    let bytes_direct = generator.generate_binary(&intent, &gen_policy)?;
    assert_eq!(bytes_from_ir, bytes_direct, "dual modes must converge");
    println!(
        "dual-mode generation converged on {} bytes",
        bytes_direct.len()
    );

    // 2. Treat the bytes as untrusted: parser + canonicalizer only.
    let module = decode_module(&bytes_direct)?;
    println!("module_id   : {}", module.module().header.module_id.0);
    println!("module_hash : {}", module.module_hash());

    // 3. Independent verification against a host policy.
    let policy = example_policy("arithmetic");
    let verified = verify(&module, &policy)?;
    println!(
        "checks      : {}",
        verified.report().checks_performed.join(", ")
    );

    // 4. Execute through a policy-bound runtime; pure code uses the deny-all host.
    let runtime = Runtime::new(ExecutionConfig::default()).bind_policy(&policy);
    let outcome = runtime.run(&verified, &mut DenyAllHost)?;
    println!(
        "status      : {} fuel={} memory_peak={}",
        outcome.result.status.label(),
        outcome.result.fuel_consumed,
        outcome.result.memory_peak
    );
    println!("outputs     : {:?}", outcome.result.outputs);
    println!(
        "evidence    : status={} outputs={}",
        outcome.evidence.status, outcome.evidence.outputs_count
    );
    assert!(outcome.result.succeeded());

    // 5. HumanView is generated from the canonical IR and pinned to its hash.
    let view =
        generate_checked(&module, Some(verified.report())).expect("view matches the module hash");
    println!("goal        : {}", view.contract.goal);
    println!(
        "effect map  : {}",
        view.effect_map
            .iter()
            .map(|line| format!("{}={}", line.scope, line.effects.join("+")))
            .collect::<Vec<_>>()
            .join(" ")
    );

    // 6. A signature envelope lives outside the module and proves origin and
    //    integrity of the bytes — never permission.
    let signing_key = signing_key_from_seed([7u8; 32]);
    let envelope = SignatureEnvelope::sign(&signing_key, &module, "example-signer", "cert-demo");
    let wire = envelope.encode()?;
    let decoded = SignatureEnvelope::decode(&wire)?;
    assert!(decoded.verify(&signing_key.verifying_key(), &module));
    println!(
        "signature   : {} wire bytes, valid for this module",
        wire.len()
    );

    // 7. Effectful example: OUTPUT_EMIT is declared by the module, allowed by
    //    the host policy, and actually performed by the host (never by the module).
    let emit = build_example("emit")?;
    let emit_policy = example_policy("emit");
    let emit_verified = verify(&emit, &emit_policy)?;
    let emit_runtime = Runtime::new(ExecutionConfig::default()).bind_policy(&emit_policy);
    let mut host = LocalHost::new(".");
    let emit_outcome = emit_runtime.run(&emit_verified, &mut host)?;
    println!(
        "emit        : status={} emitted={:?} host_outputs={:?}",
        emit_outcome.result.status.label(),
        emit_outcome
            .result
            .emitted
            .iter()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .collect::<Vec<_>>(),
        host.outputs().len()
    );
    assert_eq!(host.outputs(), &[b"hello lbm".to_vec()]);

    Ok(())
}
