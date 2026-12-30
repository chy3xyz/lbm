#![no_main]
//! ARCH-003 production KnotLang full compilation pipeline untrusted-input boundary.
//!
//! Arbitrary bytes are fed to `knot_compiler::compile` (frontend -> KSIR ->
//! Harmony Sema -> Lowering -> LBM encode -> independent verify). This target
//! asserts that the pipeline never panics, that every `Success` artifact is
//! accepted by an independent LBM verifier run from the emitted binary bytes,
//! and that a failed compilation produces diagnostics only (no binary).

use libfuzzer_sys::fuzz_target;

use knot_compiler::{CompilationError, CompilationStatus, CompilerConfig, compile};
use knot_diagnostics::{Diagnostic, DiagnosticCode};
use knot_ksir::{canonical_bytes, from_canonical_bytes, ksir_hash};
use knot_parser::MAX_SOURCE_BYTES;
use lbm_canonical::CodecLimits;
use lbm_parser::ParserConfig;

fn untrusted_source(data: &[u8]) -> String {
    let capped = &data[..data.len().min(MAX_SOURCE_BYTES + 1)];
    let mut text = String::from_utf8_lossy(capped).into_owned();
    if text.len() > MAX_SOURCE_BYTES + 1 {
        let mut end = MAX_SOURCE_BYTES + 1;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    if data.len() > MAX_SOURCE_BYTES {
        while text.len() <= MAX_SOURCE_BYTES {
            text.push('x');
        }
    }
    text
}

fn check_diagnostic(diagnostic: &Diagnostic) {
    let code: DiagnosticCode = diagnostic.code;
    assert!(diagnostic.is_error(), "failed compilation must report errors");
    assert_eq!(diagnostic.category, code.category());
    assert!(!diagnostic.message.is_empty());
}

fuzz_target!(|data: &[u8]| {
    let source = untrusted_source(data);
    let config = CompilerConfig::default();

    match compile(&source, &config) {
        Ok(artifact) => {
            assert_eq!(artifact.status, CompilationStatus::Success);
            assert!(artifact.is_trusted(), "success artifact must be trusted");
            assert!(
                !artifact.diagnostics.iter().any(Diagnostic::is_error),
                "success artifact cannot carry error diagnostics"
            );
            assert!(!artifact.binary.is_empty(), "success must emit a binary");

            // Re-derive the canonical module from the emitted binary and run
            // the independent LBM verifier against it.
            let parsed = lbm_parser::parse_module(&artifact.binary, &ParserConfig::default())
                .expect("compiled binary must be parseable by LBM 0.1 parser");
            let canonical = lbm_canonical::from_parsed(&parsed, CodecLimits::default())
                .expect("compiled binary must canonicalize");
            assert_eq!(
                lbm_encoder::encode_canonical(&canonical),
                artifact.binary.as_slice(),
                "compiled binary must be canonical"
            );
            let verified = lbm_verifier::verify(&canonical, &config.policy)
                .expect("independent LBM verifier must accept every compiled binary");
            assert!(verified.report().accepted());
            assert_eq!(verified.module_hash(), artifact.binary_hash);
            assert_eq!(verified.report().module_hash, artifact.binary_hash);

            if let Some(ksir) = &artifact.ksir {
                assert_eq!(artifact.ksir_hash.0, ksir_hash(ksir));
                let bytes = canonical_bytes(ksir);
                assert_eq!(
                    from_canonical_bytes(&bytes).as_ref(),
                    Ok(ksir),
                    "compiled KSIR must round-trip through the canonical decoder"
                );
            }
            assert_eq!(
                compile(&source, &config),
                Ok(artifact),
                "compilation must be deterministic"
            );
        }
        Err(error) => {
            // A failed compilation has no binary field: no executable artifact
            // can be produced. Check that it carries structured diagnostics.
            assert!(!error.to_string().is_empty());
            match &error {
                CompilationError::Diagnostics(diagnostics)
                | CompilationError::Verification(diagnostics) => {
                    assert!(
                        !diagnostics.is_empty(),
                        "failed compilation must report diagnostics"
                    );
                    for diagnostic in diagnostics {
                        check_diagnostic(diagnostic);
                    }
                }
                CompilationError::Encoding(diagnostic) => check_diagnostic(diagnostic),
            }
        }
    }
});
