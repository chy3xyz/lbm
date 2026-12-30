#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! KnotLang compilation pipeline orchestration (ARCH-003 §10).
//!
//! The compiler runs Frontend → KSIR → Harmony Sema → Lowering → LBM Encoding
//! → Independent Verification. A compilation never returns a binary when any
//! semantic or verification error is present.

use std::fmt;

use knot_diagnostics::{Diagnostic, DiagnosticCode};
use knot_harmony::HarmonyResult;
use knot_ksir::{KsirModule, ksir_hash};
use knot_lowering::{LoweringContext, LoweringMetadata, TargetVersion, lower_ksir};
use knot_parser::parse;
use knot_sema::{SemaConfig, analyze};
use knot_source::{SourceFile, SourceId};
use lbm_canonical::CanonicalModule;
use lbm_core::Hash256;
use lbm_encoder::{encode_canonical, encode_to_canonical};
use lbm_hash::{module_hash, sha256};
use lbm_verifier::{VerificationReport, VerifyPolicy, verify};

/// Optimization level of the compiler.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OptimizationLevel {
    /// No optimization; deterministic canonical output.
    #[default]
    None,
}

/// Configuration of one compilation (§10.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompilerConfig {
    /// Target protocol version.
    pub target: TargetVersion,
    /// Optimization level.
    pub optimization: OptimizationLevel,
    /// Whether Harmony Sema must pass before lowering.
    pub verify_harmony: bool,
    /// Whether the independent LBM verifier must pass.
    pub verify_lbm: bool,
    /// Whether debug information is emitted.
    pub emit_debug_info: bool,
    /// Host policy used for independent LBM verification.
    pub policy: VerifyPolicy,
}

impl Default for CompilerConfig {
    fn default() -> Self {
        Self {
            target: TargetVersion::Lbm01,
            optimization: OptimizationLevel::None,
            verify_harmony: true,
            verify_lbm: true,
            emit_debug_info: false,
            policy: VerifyPolicy::default(),
        }
    }
}

/// Compilation outcome status (§10.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompilationStatus {
    /// All enabled checks passed and a binary was produced.
    Success,
    /// Compilation failed; no executable artifact exists.
    Failed,
}

/// Traceable evidence collected during compilation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceMetadata {
    /// Three-source harmony verification result.
    pub harmony: Option<HarmonyResult>,
    /// Semantic fidelity metadata from lowering.
    pub lowering: Option<LoweringMetadata>,
    /// Independent LBM verification report.
    pub verification: Option<VerificationReport>,
}

/// Successful compilation artifact (§10.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompilationArtifact {
    /// Canonical LBM 0.1 binary bytes.
    pub binary: Vec<u8>,
    /// SHA-256 of the source text.
    pub source_hash: Hash256,
    /// SHA-256 of canonical KSIR bytes.
    pub ksir_hash: Hash256,
    /// SHA-256 of the canonical LBM binary.
    pub binary_hash: Hash256,
    /// Structured diagnostics (warnings only on success).
    pub diagnostics: Vec<Diagnostic>,
    /// Traceable compile-time evidence.
    pub evidence_metadata: EvidenceMetadata,
    /// Explicit success/failure status.
    pub status: CompilationStatus,
}

impl CompilationArtifact {
    /// Canonical module representation of the produced binary.
    pub fn canonical(&self) -> Option<CanonicalModule> {
        if self.status != CompilationStatus::Success {
            return None;
        }
        let parsed =
            lbm_parser::parse_module(&self.binary, &lbm_parser::ParserConfig::default()).ok()?;
        lbm_canonical::from_parsed(&parsed, lbm_canonical::CodecLimits::default()).ok()
    }
}

/// Structured compilation failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompilationError {
    /// Frontend, resolution, type, harmony or lowering diagnostics.
    Diagnostics(Vec<Diagnostic>),
    /// LBM canonical encoding failure.
    Encoding(Diagnostic),
    /// Independent LBM verification failure.
    Verification(Vec<Diagnostic>),
}

impl fmt::Display for CompilationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Diagnostics(diagnostics) | Self::Verification(diagnostics) => {
                write!(
                    f,
                    "compilation failed with {} diagnostic(s)",
                    diagnostics.len()
                )?;
                for diagnostic in diagnostics {
                    write!(f, "\n  - {diagnostic}")?;
                }
                Ok(())
            }
            Self::Encoding(diagnostic) => write!(f, "encoding failed: {diagnostic}"),
        }
    }
}

impl std::error::Error for CompilationError {}

/// Compile `source` into a canonical LBM 0.1 binary.
pub fn compile(
    source: &str,
    config: &CompilerConfig,
) -> Result<CompilationArtifact, CompilationError> {
    let source_file = SourceFile::new(SourceId(0), "<input>", source);
    let source_hash = sha256(source.as_bytes());
    let mut diagnostics = Vec::new();

    let parsed = parse(&source_file);
    diagnostics.extend(parsed.diagnostics);
    if has_errors(&diagnostics) {
        return Err(CompilationError::Diagnostics(diagnostics));
    }
    let Some(ast) = parsed.module else {
        return Err(CompilationError::Diagnostics(diagnostics));
    };

    let sema = analyze(
        &ast,
        &SemaConfig {
            source_hash: hex(&source_hash),
            target_abi: config.target.abi(),
        },
    );
    diagnostics.extend(sema.diagnostics);
    if has_errors(&diagnostics) {
        return Err(CompilationError::Diagnostics(diagnostics));
    }
    let (Some(ksir), Some(harmony)) = (sema.ksir, sema.harmony) else {
        return Err(CompilationError::Diagnostics(diagnostics));
    };
    if config.verify_harmony && !harmony.passed {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::K704,
            "Harmony Sema did not accept all mandatory three-source relations",
            None,
        ));
        return Err(CompilationError::Diagnostics(diagnostics));
    }

    let lowered = lower_ksir(
        &ksir,
        &harmony,
        &LoweringContext {
            target: config.target,
            ..LoweringContext::default()
        },
    )
    .map_err(|error| CompilationError::Diagnostics(error.diagnostics))?;

    let canonical = encode_to_canonical(lowered.module.clone()).map_err(|error| {
        CompilationError::Encoding(Diagnostic::error(
            DiagnosticCode::K901,
            format!("LBM canonical encoding failed: {error}"),
            None,
        ))
    })?;
    let binary = encode_canonical(&canonical).to_vec();
    let binary_hash = module_hash(&binary);

    let verification = if config.verify_lbm {
        match verify(&canonical, &config.policy) {
            Ok(verified) => Some(verified.report().clone()),
            Err(error) => {
                let mut lbm_diagnostics = diagnostics;
                lbm_diagnostics.extend(error.diagnostics().iter().map(|diagnostic| {
                    Diagnostic::error(
                        DiagnosticCode::K1001,
                        format!("[{:?}] {}", diagnostic.code, diagnostic.message),
                        None,
                    )
                }));
                return Err(CompilationError::Verification(lbm_diagnostics));
            }
        }
    } else {
        None
    };

    Ok(CompilationArtifact {
        binary,
        source_hash,
        ksir_hash: Hash256(ksir_hash(&ksir)),
        binary_hash,
        diagnostics,
        evidence_metadata: EvidenceMetadata {
            harmony: Some(harmony),
            lowering: Some(lowered.metadata),
            verification,
        },
        status: CompilationStatus::Success,
    })
}

/// Compile a KnotLang source file into a canonical LBM binary.
pub fn compile_file(
    path: &str,
    config: &CompilerConfig,
) -> Result<CompilationArtifact, CompilationError> {
    let source = std::fs::read_to_string(path).map_err(|error| {
        CompilationError::Diagnostics(vec![Diagnostic::error(
            DiagnosticCode::K101,
            format!("cannot read `{path}`: {error}"),
            None,
        )])
    })?;
    compile(&source, config)
}

/// Stop at semantic analysis and return KSIR plus Harmony results for tooling.
pub fn analyze_source(
    source: &str,
    config: &CompilerConfig,
) -> (Option<KsirModule>, Option<HarmonyResult>, Vec<Diagnostic>) {
    let source_file = SourceFile::new(SourceId(0), "<input>", source);
    let parsed = parse(&source_file);
    let mut diagnostics = parsed.diagnostics;
    let Some(ast) = parsed.module else {
        return (None, None, diagnostics);
    };
    let sema = analyze(
        &ast,
        &SemaConfig {
            source_hash: hex(&sha256(source.as_bytes())),
            target_abi: config.target.abi(),
        },
    );
    diagnostics.extend(sema.diagnostics);
    (sema.ksir, sema.harmony, diagnostics)
}

fn has_errors(diagnostics: &[Diagnostic]) -> bool {
    diagnostics.iter().any(Diagnostic::is_error)
}

fn hex(hash: &Hash256) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(64);
    for byte in hash.0 {
        text.push(HEX[(byte >> 4) as usize] as char);
        text.push(HEX[(byte & 0x0f) as usize] as char);
    }
    text
}
