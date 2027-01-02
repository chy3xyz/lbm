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
use knot_sc_lower::{ScLoweringContext, lower_stage_a};
use knot_sema::{SemaConfig, VisibilityCheck, analyze, analyze_with_visibility};
use knot_source::{SourceFile, SourceId};
use lbm_canonical::CanonicalModule;
use lbm_core::Hash256;
use lbm_encoder::{encode_canonical, encode_to_canonical};
use lbm_hash::{module_hash, sha256};
use lbm_sc_core::{ScHash, ScModule};
use lbm_sc_verifier::{VerificationReport as ScVerificationReport, VerifyPolicy as ScVerifyPolicy};
use lbm_verifier::{VerificationReport, VerifiedModule, VerifyPolicy, verify};
pub use module::{
    ExportEntry, ExportKind, ExportTable, LoadedModules, MAX_DEPTH, MAX_MODULE_PATHS, MAX_MODULES,
    MAX_TOTAL_SOURCE_BYTES, ModuleLimits, SourceMap, Visibility, VisibilityAnnotation,
    load_modules, load_modules_with_sources,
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
    /// Independent LBM 0.2 verification report (Stage A only).
    pub sc_verification: Option<ScVerificationReport>,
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
    /// LBM 0.2 Semantic Contract module (Stage A only).
    pub sc_module: Option<ScModule>,
    /// Canonical hash of the Stage A semantic contract.
    pub semantic_contract_hash: Option<ScHash>,
    /// Canonical LBM 0.2 binary bytes (Stage A only; identical to `binary`).
    pub sc_binary: Option<Vec<u8>>,
    /// Independent LBM 0.2 verifier report (Stage A only).
    pub sc_verification: Option<ScVerificationReport>,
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
                sc_verification: None,
            },
            status: CompilationStatus::Success,
            sc_module: None,
            semantic_contract_hash: None,
            sc_binary: None,
            sc_verification: None,
        })
    }

    /// Private Stage A constructor enforcing the same verifier-issued
    /// invariant against the LBM 0.2 `VerificationReport`.
    #[allow(clippy::too_many_arguments)]
    fn verified_stage_a(
        binary: Vec<u8>,
        source_hash: Hash256,
        ksir_hash: Hash256,
        diagnostics: Vec<Diagnostic>,
        ksir: KsirModule,
        harmony: HarmonyResult,
        module: ScModule,
        semantic_contract_hash: ScHash,
        report: ScVerificationReport,
    ) -> Result<Self, CompilationError> {
        if has_errors(&diagnostics) {
            return Err(CompilationError::Diagnostics(diagnostics));
        }
        if !report.accepted || report.module_hash != module.evidence_binding.module_hash {
            return Err(CompilationError::Verification(vec![Diagnostic::error(
                DiagnosticCode::K1001,
                "independent LBM 0.2 verifier did not accept the generated binary",
                None,
            )]));
        }
        let binary_hash = Hash256(report.module_hash);
        Ok(Self {
            binary: binary.clone(),
            source_hash,
            ksir_hash,
            binary_hash,
            diagnostics,
            ksir: Some(ksir),
            evidence_metadata: EvidenceMetadata {
                harmony: Some(harmony),
                lowering: None,
                verification: None,
                sc_verification: Some(report.clone()),
            },
            status: CompilationStatus::Success,
            sc_module: Some(module),
            semantic_contract_hash: Some(semantic_contract_hash),
            sc_binary: Some(binary),
            sc_verification: Some(report),
        })
    }

    /// True only for a trusted artifact: `Success` with verifier evidence and
    /// no error diagnostics (ARCH-003 §10.2, §11.3).
    pub fn is_trusted(&self) -> bool {
        self.status == CompilationStatus::Success
            && (self.evidence_metadata.verification.is_some()
                || self.evidence_metadata.sc_verification.is_some())
            && !has_errors(&self.diagnostics)
    }

    /// Canonical module representation of the produced binary.
    ///
    /// Returns `None` for Stage A (`LBM02SC`) artifacts: no LBM 0.1 canonical
    /// representation is fabricated for ABI 2 binaries.
    pub fn canonical(&self) -> Option<CanonicalModule> {
        if !self.is_trusted() || self.sc_module.is_some() {
            return None;
        }
        let parsed =
            lbm_parser::parse_module(&self.binary, &lbm_parser::ParserConfig::default()).ok()?;
        lbm_canonical::from_parsed(&parsed, lbm_canonical::CodecLimits::default()).ok()
    }

    /// Borrow the LBM 0.2 Semantic Contract module (Stage A only).
    pub fn sc_module(&self) -> Option<&ScModule> {
        self.sc_module.as_ref()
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

    compile_ast(
        &ast,
        source_hash,
        &HashSet::new(),
        config,
        None,
        diagnostics,
    )
}

/// Compile a previously linked [`LoadedModules`] unit into one canonical LBM
/// 0.1 binary.
pub fn compile_loaded(
    loaded: &LoadedModules,
    config: &CompilerConfig,
) -> Result<CompilationArtifact, CompilationError> {
    validate_gates(config)?;
    let visibility = VisibilityCheck {
        exports: loaded.export_table.clone(),
        require_pub: loaded.require_pub,
    };
    compile_ast(
        &loaded.ast,
        loaded.source_hash,
        &loaded.known_modules,
        config,
        Some(&visibility),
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
    let visibility = VisibilityCheck {
        exports: loaded.export_table.clone(),
        require_pub: loaded.require_pub,
    };
    let sema = analyze_with_visibility(
        &loaded.ast,
        &SemaConfig {
            source_hash: hex(&loaded.source_hash),
            target_abi: config.target.abi(),
        },
        &loaded.known_modules,
        Some(&visibility),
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
    visibility: Option<&VisibilityCheck>,
    mut diagnostics: Vec<Diagnostic>,
) -> Result<CompilationArtifact, CompilationError> {
    let sema = analyze_with_visibility(
        ast,
        &SemaConfig {
            source_hash: hex(&source_hash),
            target_abi: config.target.abi(),
        },
        known_modules,
        visibility,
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

    if config.target == TargetVersion::Lbm02Sc {
        return compile_ast_stage_a(source_hash, config, diagnostics, ksir, harmony);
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

/// Derive the Stage A `VerifyPolicy` from the host configuration without
/// weakening any deny-by-default restriction.
pub fn sc_policy_from(policy: &VerifyPolicy) -> ScVerifyPolicy {
    ScVerifyPolicy {
        allowed_capabilities: policy
            .allowed_capabilities
            .iter()
            .map(|grant| grant.operation.clone())
            .collect(),
        allowed_effects: policy.allowed_effects.bits(),
        max_fuel: policy.max_fuel,
        max_memory: policy.max_memory,
    }
}

fn compile_ast_stage_a(
    source_hash: Hash256,
    config: &CompilerConfig,
    diagnostics: Vec<Diagnostic>,
    ksir: KsirModule,
    harmony: HarmonyResult,
) -> Result<CompilationArtifact, CompilationError> {
    let sc_policy = sc_policy_from(&config.policy);
    let context = ScLoweringContext {
        source_hash: source_hash.0,
        policy: sc_policy.clone(),
    };
    let lowered =
        lower_stage_a(&ksir, &harmony, &context).map_err(CompilationError::Diagnostics)?;
    // `lower_stage_a` already runs `lbm_sc_verifier::verify` as its final gate;
    // re-run byte-level verification against the compiler's own policy so the
    // artifact binds a fresh verifier report.
    let verified = lbm_sc_verifier::verify(&lowered.binary, &sc_policy).map_err(|failures| {
        CompilationError::Verification(
            failures
                .into_iter()
                .map(|failure| {
                    Diagnostic::error(
                        DiagnosticCode::K1001,
                        format!("LBM 0.2 verifier rejected the generated binary: {failure}"),
                        None,
                    )
                })
                .collect(),
        )
    })?;
    let ksir_hash = Hash256(ksir_hash(&ksir));
    CompilationArtifact::verified_stage_a(
        lowered.binary,
        source_hash,
        ksir_hash,
        diagnostics,
        ksir,
        harmony,
        lowered.module,
        lowered.semantic_contract_hash,
        verified.report().clone(),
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

#[cfg(test)]
mod tests {
    use super::*;

    const STAGE_A_SOURCE: &str = r#"module "knot.stage_a.compiler";
effect PURE;
budget fuel 100000 memory 65536 timeout 1000 input 4096 output 4096 capcalls 0;

material Counter { property value: u64; state Ready; effect PURE; }
symbol CountView { representation Scalar; source Counter; }
meaning Compute { intent "compute deterministic result"; scope Counter; priority 1; authority Declared; evidence PURE; condition "pure state"; }
harmony material_symbol Counter -> CountView { mapping "scalar projection"; }
harmony symbol_meaning CountView -> Compute { condition "declared intent"; }
harmony material_meaning Counter -> Compute { condition "pure state"; }

type Point { property x: u64; property y: u64; }
type Shape { Circle(u64); Rect; }

fn main() -> u64 {
    let p: Point = Point { x: 3, y: 4 };
    let s: Shape = Shape::Circle(7);
    let a: [u64; 2] = [10, 20];
    let t: (u64, bool) = (1, true);
    let o: Option<u64> = Option::Some(0);
    let r: Result<u64, unit> = Result::Ok(0);
    let v: u64 = p.x + p.y + a[1] + payload_of(s, Shape::Circle) + payload_of(o, Option::Some) + payload_of(r, Result::Ok);
    return v;
}
"#;

    fn stage_a_config() -> CompilerConfig {
        CompilerConfig {
            target: TargetVersion::Lbm02Sc,
            ..CompilerConfig::default()
        }
    }

    #[test]
    fn stage_a_artifact_binds_verifier_report_and_omits_canonical() {
        let artifact = compile(STAGE_A_SOURCE, &stage_a_config()).expect("stage A compile");
        assert_eq!(artifact.status, CompilationStatus::Success);
        assert!(artifact.is_trusted());
        assert!(artifact.binary.starts_with(lbm_sc_core::MAGIC));
        assert_eq!(artifact.sc_binary.as_ref(), Some(&artifact.binary));
        assert!(artifact.canonical().is_none());
        let module = artifact.sc_module().expect("Stage A module");
        assert_eq!(module.functions[0].name, "main");
        let report = artifact
            .evidence_metadata
            .sc_verification
            .as_ref()
            .expect("SC verification report");
        assert!(report.accepted);
        assert_eq!(artifact.binary_hash, Hash256(report.module_hash));
        assert_eq!(artifact.binary_hash.0, module.evidence_binding.module_hash);
        assert_eq!(
            artifact.semantic_contract_hash,
            Some(report.semantic_contract_hash)
        );
        assert_eq!(
            artifact.semantic_contract_hash,
            Some(module.evidence_binding.semantic_contract_hash)
        );
        assert_eq!(artifact.evidence_metadata.verification, None);
    }

    #[test]
    fn analyze_source_honors_target_abi() {
        let (ksir, harmony, diagnostics) = analyze_source(STAGE_A_SOURCE, &stage_a_config());
        assert!(
            diagnostics.iter().all(|d| !d.is_error()),
            "unexpected diagnostics: {diagnostics:?}"
        );
        assert_eq!(ksir.as_ref().expect("ksir").header.target_abi, 2);
        assert!(harmony.as_ref().expect("harmony").passed);

        let (ksir_01, _, diagnostics_01) =
            analyze_source(STAGE_A_SOURCE, &CompilerConfig::default());
        assert_eq!(ksir_01.as_ref().expect("ksir").header.target_abi, 1);
        assert!(
            diagnostics_01
                .iter()
                .any(|d| d.code == DiagnosticCode::K301)
        );
    }

    #[test]
    fn stage_a_policy_conversion_preserves_deny_by_default() {
        let policy = VerifyPolicy::default();
        let sc = sc_policy_from(&policy);
        assert_eq!(sc.allowed_effects, 0);
        assert!(sc.allowed_capabilities.is_empty());
        assert_eq!(sc.max_fuel, policy.max_fuel);
        assert_eq!(sc.max_memory, policy.max_memory);
    }
}
