#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! KnotLang compilation pipeline orchestration (ARCH-003 §10).
//!
//! The compiler runs Frontend → KSIR → Harmony Sema → Lowering → LBM Encoding
//! → Independent Verification. A compilation never returns a binary when any
//! semantic or verification error is present.
//!
//! [`compile`] keeps single-source string semantics for API compatibility.
//! [`load_modules`] + [`compile_loaded`] (or [`compile_file_with_paths`])
//! perform deterministic multi-file module linking: all imported `.knot` files
//! are merged into one AST compilation unit before semantic analysis.

pub mod module;

use std::collections::HashSet;
use std::fmt;

use knot_diagnostics::{Diagnostic, DiagnosticCode};
use knot_harmony::HarmonyResult;
use knot_ksir::{KsirModule, ksir_hash};
use knot_lowering::{LoweringContext, LoweringMetadata, TargetVersion, lower_ksir};
use knot_parser::parse;
use knot_sema::{SemaConfig, analyze, analyze_with_imports};
use knot_source::{SourceFile, SourceId};
use lbm_canonical::CanonicalModule;
use lbm_core::Hash256;
use lbm_encoder::{encode_canonical, encode_to_canonical};
use lbm_hash::{module_hash, sha256};
use lbm_verifier::{VerificationReport, VerifiedModule, VerifyPolicy, verify};
pub use module::{
    LoadedModules, MAX_DEPTH, MAX_MODULE_PATHS, MAX_MODULES, MAX_TOTAL_SOURCE_BYTES, ModuleLimits,
    SourceMap, load_modules, load_modules_with_sources,
};

/// Compiler version, managed independently from the language version (§14.1).
pub const COMPILER_VERSION: &str = "0.3.0";

/// KnotLang language version (§14.1).
pub const LANGUAGE_VERSION: &str = "0.1";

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

/// Outcome of a semantic analysis pass (KSIR, Harmony evidence, diagnostics).
pub type AnalysisOutcome = (Option<KsirModule>, Option<HarmonyResult>, Vec<Diagnostic>);

/// Outcome of loading a module graph and analyzing its merged AST.
pub type LoadedAnalysisOutcome = (
    LoadedModules,
    Option<KsirModule>,
    Option<HarmonyResult>,
    Vec<Diagnostic>,
);

/// Compilation outcome status (§10.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompilationStatus {
    /// All mandatory checks passed and a binary was produced.
    Success,
    /// Compilation failed; no executable artifact exists.
    ///
    /// `compile()` reports failures through `Result::Err(CompilationError)`
    /// rather than returning a `Failed` artifact, so no caller can mistake a
    /// failed compilation for a trusted binary.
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
///
/// The only producer of a `Success` artifact is `compile()` via the private
/// `CompilationArtifact::verified` constructor, which binds the binary to a
/// verifier-issued `VerifiedModule` token.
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
    /// KSIR module for tooling inspection (three-source nodes and relations).
    pub ksir: Option<KsirModule>,
    /// Traceable compile-time evidence.
    pub evidence_metadata: EvidenceMetadata,
    /// Explicit success/failure status.
    pub status: CompilationStatus,
}

impl CompilationArtifact {
    /// Private constructor enforcing the §10.2 / §11.3 invariant:
    /// `Success` requires independent verifier evidence and no error diagnostics.
    #[allow(clippy::too_many_arguments)]
    fn verified(
        binary: Vec<u8>,
        source_hash: Hash256,
        ksir_hash: Hash256,
        binary_hash: Hash256,
        diagnostics: Vec<Diagnostic>,
        ksir: KsirModule,
        harmony: HarmonyResult,
        lowering: LoweringMetadata,
        verified: &VerifiedModule,
    ) -> Result<Self, CompilationError> {
        if has_errors(&diagnostics) {
            return Err(CompilationError::Diagnostics(diagnostics));
        }
        let report = verified.report().clone();
        if !report.accepted() || report.module_hash != binary_hash {
            return Err(CompilationError::Verification(vec![Diagnostic::error(
                DiagnosticCode::K1001,
                "independent LBM verifier did not accept the generated binary",
                None,
            )]));
        }
        Ok(Self {
            binary,
            source_hash,
            ksir_hash,
            binary_hash,
            diagnostics,
            ksir: Some(ksir),
            evidence_metadata: EvidenceMetadata {
                harmony: Some(harmony),
                lowering: Some(lowering),
                verification: Some(report),
            },
            status: CompilationStatus::Success,
        })
    }

    /// True only for a trusted artifact: `Success` with verifier evidence and
    /// no error diagnostics (ARCH-003 §10.2, §11.3).
    pub fn is_trusted(&self) -> bool {
        self.status == CompilationStatus::Success
            && self.evidence_metadata.verification.is_some()
            && !has_errors(&self.diagnostics)
    }

    /// Canonical module representation of the produced binary.
    pub fn canonical(&self) -> Option<CanonicalModule> {
        if !self.is_trusted() {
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
///
/// This string entry point keeps single-source semantics (imports are only
/// syntax/name checked). For real multi-file linking use [`load_modules`] with
/// [`compile_loaded`], or [`compile_file_with_paths`].
pub fn compile(
    source: &str,
    config: &CompilerConfig,
) -> Result<CompilationArtifact, CompilationError> {
    // §11.2 untrusted-input boundary: reject oversized sources before any
    // lexer/parser work so a hostile input cannot exhaust compiler resources.
    if source.len() > knot_parser::MAX_SOURCE_BYTES {
        return Err(CompilationError::Diagnostics(vec![source_too_large(
            source.len(),
        )]));
    }
    validate_gates(config)?;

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

    compile_ast(&ast, source_hash, &HashSet::new(), config, diagnostics)
}

/// Compile a previously linked [`LoadedModules`] unit into one canonical LBM
/// 0.1 binary.
pub fn compile_loaded(
    loaded: &LoadedModules,
    config: &CompilerConfig,
) -> Result<CompilationArtifact, CompilationError> {
    validate_gates(config)?;
    compile_ast(
        &loaded.ast,
        loaded.source_hash,
        &loaded.known_modules,
        config,
        loaded.diagnostics.clone(),
    )
}

/// Load `path` and its transitive imports from `module_paths` (default: the
/// entry file's directory) and compile the merged unit into one LBM 0.1 binary.
pub fn compile_file_with_paths(
    path: &str,
    module_paths: &[String],
    config: &CompilerConfig,
) -> Result<CompilationArtifact, CompilationError> {
    let loaded = load_modules(path, module_paths, &ModuleLimits::default())?;
    compile_loaded(&loaded, config)
}

/// Compile a KnotLang source file into a canonical LBM binary.
///
/// Uses the entry file's directory as the module search path, so imported
/// modules are linked deterministically.
pub fn compile_file(
    path: &str,
    config: &CompilerConfig,
) -> Result<CompilationArtifact, CompilationError> {
    compile_file_with_paths(path, &[], config)
}

/// Stop at semantic analysis and return KSIR plus Harmony results for tooling.
pub fn analyze_source(source: &str, config: &CompilerConfig) -> AnalysisOutcome {
    if source.len() > knot_parser::MAX_SOURCE_BYTES {
        return (None, None, vec![source_too_large(source.len())]);
    }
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

/// Stop at semantic analysis for a linked [`LoadedModules`] unit.
pub fn analyze_loaded(loaded: &LoadedModules, config: &CompilerConfig) -> AnalysisOutcome {
    let mut diagnostics = loaded.diagnostics.clone();
    let sema = analyze_with_imports(
        &loaded.ast,
        &SemaConfig {
            source_hash: hex(&loaded.source_hash),
            target_abi: config.target.abi(),
        },
        &loaded.known_modules,
    );
    diagnostics.extend(sema.diagnostics);
    (sema.ksir, sema.harmony, diagnostics)
}

/// Load a file and stop at semantic analysis, returning the source map for
/// exact `file:line:column` diagnostic rendering.
pub fn analyze_file_with_paths(
    path: &str,
    module_paths: &[String],
    config: &CompilerConfig,
) -> Result<LoadedAnalysisOutcome, CompilationError> {
    let loaded = load_modules(path, module_paths, &ModuleLimits::default())?;
    let (ksir, harmony, diagnostics) = analyze_loaded(&loaded, config);
    Ok((loaded, ksir, harmony, diagnostics))
}

fn validate_gates(config: &CompilerConfig) -> Result<(), CompilationError> {
    // §11.3.1/2/8: verification gates are mandatory configuration, never
    // bypassable switches. Keep the §10.1 config fields, but reject `false`.
    let mut disabled = Vec::new();
    if !config.verify_harmony {
        disabled.push(
            Diagnostic::error(
                DiagnosticCode::K704,
                "verification gate `verify_harmony` cannot be disabled (ARCH-003 §11.3)",
                None,
            )
            .with_help("set verify_harmony = true; Harmony Sema must pass before lowering"),
        );
    }
    if !config.verify_lbm {
        disabled.push(
            Diagnostic::error(
                DiagnosticCode::K1001,
                "verification gate `verify_lbm` cannot be disabled (ARCH-003 §11.3)",
                None,
            )
            .with_help("set verify_lbm = true; the independent LBM verifier must run"),
        );
    }
    if disabled.is_empty() {
        Ok(())
    } else {
        Err(CompilationError::Diagnostics(disabled))
    }
}

fn compile_ast(
    ast: &knot_ast::Module,
    source_hash: Hash256,
    known_modules: &HashSet<String>,
    config: &CompilerConfig,
    mut diagnostics: Vec<Diagnostic>,
) -> Result<CompilationArtifact, CompilationError> {
    let sema = analyze_with_imports(
        ast,
        &SemaConfig {
            source_hash: hex(&source_hash),
            target_abi: config.target.abi(),
        },
        known_modules,
    );
    diagnostics.extend(sema.diagnostics);
    if has_errors(&diagnostics) {
        return Err(CompilationError::Diagnostics(diagnostics));
    }
    let (Some(ksir), Some(harmony)) = (sema.ksir, sema.harmony) else {
        return Err(CompilationError::Diagnostics(diagnostics));
    };
    if !harmony.passed {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::K704,
            "Harmony Sema did not accept all mandatory three-source relations",
            None,
        ));
        return Err(CompilationError::Diagnostics(diagnostics));
    }

    // §9.3 / §10.1: the host policy used for independent verification must
    // also be the policy lowering checks capabilities against. Resource
    // ceilings stay at their defaults so the independent verifier remains the
    // single authority for resource-limit diagnostics.
    let lowering_context = LoweringContext {
        target: config.target,
        capability_policy: knot_lowering::CapabilityPolicy {
            grants: config.policy.allowed_capabilities.clone(),
            ..knot_lowering::CapabilityPolicy::default()
        },
        ..LoweringContext::default()
    };
    let lowered = lower_ksir(&ksir, &harmony, &lowering_context)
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

    // §11.3.2/8: always run the independent verifier on the canonical module.
    let verified = match verify(&canonical, &config.policy) {
        Ok(verified) => verified,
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
    };
    let ksir_hash = Hash256(ksir_hash(&ksir));

    CompilationArtifact::verified(
        binary,
        source_hash,
        ksir_hash,
        binary_hash,
        diagnostics,
        ksir,
        harmony,
        lowered.metadata,
        &verified,
    )
}

/// K001 boundary diagnostic for sources exceeding `MAX_SOURCE_BYTES` (§11.2).
pub(crate) fn source_too_large(len: usize) -> Diagnostic {
    Diagnostic::error(
        DiagnosticCode::K001,
        format!(
            "source size {len} bytes exceeds the maximum of {} bytes",
            knot_parser::MAX_SOURCE_BYTES
        ),
        None,
    )
    .with_help("split the input into smaller modules before compiling (ARCH-003 §11.2)")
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
