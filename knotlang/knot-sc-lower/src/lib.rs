#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Stage A lowering (ADR-034 / ABI 2): KSIR → `ScModule` → `LBM02SC` binary.
//!
//! Every emitted binary is independently verified by `lbm_sc_verifier` before
//! it is returned; no unverified bytes and no forged `Valid` / `Verified`
//! evidence ever leave this crate. Non-executing semantic content is recorded
//! verbatim in [`ScLoweringResult::non_executing_metadata`].

mod codegen;
mod contract;
mod types;

use std::collections::BTreeMap;

use knot_diagnostics::{Diagnostic, DiagnosticCode, Span};
use knot_harmony::HarmonyResult;
use knot_ksir::KsirModule;
use lbm_sc_core::{
    ABI_VERSION, FORMAT_VERSION, MAGIC, SECTION_BUDGET, SECTION_CONSTANT_POOL, SECTION_EFFECTS,
    SECTION_EVIDENCE_BINDING, SECTION_FUNCTIONS, SECTION_HEADER, SECTION_SEMANTIC_CONTRACT,
    SECTION_TYPE_TABLE, ScBudget, ScCapabilityGrant, ScEffectTable, ScError, ScHash, ScHeader,
    ScModule, ScValue, SemanticContract, canonical_contract_bytes, compute_evidence_binding,
    decode_module, encode_module, encode_sections, semantic_contract_hash, sha256_domain,
};
use lbm_sc_verifier::VerifyPolicy;

use types::TypeRegistry;

/// Context for one Stage A lowering pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScLoweringContext {
    /// SHA-256 hash of the source artifact carried in `ScHeader.source_hash`.
    pub source_hash: ScHash,
    /// Explicit deny-by-default verification policy.
    pub policy: VerifyPolicy,
}

/// Verified `LBM02SC` (ABI 2) lowering result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScLoweringResult {
    /// Canonical `LBM02SC` binary accepted by `lbm_sc_verifier::verify`.
    pub binary: Vec<u8>,
    /// Canonical decoded module structure.
    pub module: ScModule,
    /// Canonical hash of `module.contract`.
    pub semantic_contract_hash: ScHash,
    /// Descriptive KSIR content with no executable counterpart.
    pub non_executing_metadata: Vec<String>,
}

pub(crate) struct Lowerer {
    ksir: KsirModule,
    harmony: HarmonyResult,
    diagnostics: Vec<Diagnostic>,
    types: TypeRegistry,
    constant_pool: Vec<ScValue>,
    constants: BTreeMap<Vec<u8>, u32>,
    constant_bytes: usize,
    non_executing_metadata: Vec<String>,
    codegen_ordered: Option<Vec<knot_ksir::KsirFunction>>,
    codegen_params: Option<Vec<lbm_sc_core::ScType>>,
    codegen_param_names: Option<BTreeMap<String, usize>>,
    codegen_local_slots: Option<BTreeMap<String, usize>>,
    codegen_next_local: usize,
    codegen_terminated: bool,
    codegen_call_stack: Vec<String>,
    codegen_local_types: Vec<Option<lbm_sc_core::ScType>>,
    codegen_return_keeps_stack: bool,
}

/// Lower `ksir` and its `harmony` evidence into a verified `LBM02SC` binary.
///
/// Returns every `K301` / `K704` / `K901` / `K1001` diagnostic on refusal.
pub fn lower_stage_a(
    ksir: &KsirModule,
    harmony: &HarmonyResult,
    context: &ScLoweringContext,
) -> Result<ScLoweringResult, Vec<Diagnostic>> {
    let mut lowerer = Lowerer {
        ksir: ksir.clone(),
        harmony: harmony.clone(),
        diagnostics: Vec::new(),
        types: TypeRegistry::new(),
        constant_pool: Vec::new(),
        constants: BTreeMap::new(),
        constant_bytes: 0,
        non_executing_metadata: Vec::new(),
        codegen_ordered: None,
        codegen_params: None,
        codegen_param_names: None,
        codegen_local_slots: None,
        codegen_next_local: 0,
        codegen_terminated: false,
        codegen_call_stack: Vec::new(),
        codegen_local_types: Vec::new(),
        codegen_return_keeps_stack: false,
    };

    if ksir.header.target_abi != ABI_VERSION {
        lowerer.diagnostics.push(Diagnostic::error(
            DiagnosticCode::K301,
            format!(
                "Stage A lowering requires KSIR target_abi 2 (ADR-034), got {}",
                ksir.header.target_abi
            ),
            None,
        ));
        return Err(lowerer.diagnostics);
    }

    let _ = lowerer.collect_types();
    let contract: Option<SemanticContract> = if lowerer.diagnostics.is_empty() {
        lowerer.build_contract().ok()
    } else {
        None
    };
    let functions: Option<Vec<lbm_sc_core::ScFunction>> = if lowerer.diagnostics.is_empty() {
        lowerer.lower_functions().ok()
    } else {
        None
    };
    if !lowerer.diagnostics.is_empty() {
        return Err(lowerer.diagnostics);
    }
    let (Some(contract), Some(functions)) = (contract, functions) else {
        return Err(lowerer.diagnostics);
    };

    // Effects and capability grants must be covered by the host policy; never
    // strip undeclared effects or grants to make verification pass.
    let undeclared_effects = ksir.effects & !context.policy.allowed_effects;
    if undeclared_effects != 0 {
        lowerer.reject(
            DiagnosticCode::K301,
            format!(
                "module declares effect bits {undeclared_effects:#x} not allowed by the verification policy"
            ),
            None,
        );
    }
    let mut grants = Vec::with_capacity(ksir.capabilities.len());
    for capability in &ksir.capabilities {
        if !context
            .policy
            .allowed_capabilities
            .contains(&capability.operation)
        {
            lowerer.reject(
                DiagnosticCode::K301,
                format!(
                    "capability `{}` operation `{}` is not allowed by the verification policy",
                    capability.id, capability.operation
                ),
                None,
            );
        }
        grants.push(ScCapabilityGrant {
            name: capability.id.clone(),
            operation: capability.operation.clone(),
            resource: capability.resource.clone(),
            quota: capability.quota,
            revocation_id: capability.revocation_id.clone(),
            expiry: capability.expiry,
        });
    }
    if !lowerer.diagnostics.is_empty() {
        return Err(lowerer.diagnostics);
    }

    let module_name = ksir.header.module_id.clone();
    let source_hash = context.source_hash;
    let budget = ScBudget {
        fuel: ksir.budget.fuel,
        memory: ksir.budget.memory,
        timeout: ksir.budget.timeout,
        input: ksir.budget.input,
        output: ksir.budget.output,
        capcalls: u64::from(ksir.budget.capcalls),
    };

    let mut module = ScModule {
        header: ScHeader {
            module_name,
            source_hash,
            entry_function: 0,
        },
        type_table: lowerer.types.table.clone(),
        constant_pool: lowerer.constant_pool.clone(),
        functions,
        contract,
        budget,
        effects: ScEffectTable {
            effects: ksir.effects,
            grants,
        },
        evidence_binding: seed_module()
            .map_err(|err| {
                vec![Diagnostic::error(
                    DiagnosticCode::K901,
                    format!("cannot seed evidence binding: {err}"),
                    None,
                )]
            })?
            .evidence_binding,
    };
    module.evidence_binding = compute_evidence_binding(&module).map_err(|err| {
        vec![Diagnostic::error(
            DiagnosticCode::K901,
            format!("cannot compute evidence binding: {err}"),
            None,
        )]
    })?;
    let contract_hash = semantic_contract_hash(&module.contract).map_err(|err| {
        vec![Diagnostic::error(
            DiagnosticCode::K901,
            format!("cannot compute semantic contract hash: {err}"),
            None,
        )]
    })?;
    let binary = encode_module(&module).map_err(|err| {
        vec![Diagnostic::error(
            DiagnosticCode::K901,
            format!("LBM02SC canonical encoding failed: {err}"),
            None,
        )]
    })?;

    // Independent verifier gate (ADR-013): never return unverified bytes.
    let verified = lbm_sc_verifier::verify(&binary, &context.policy).map_err(|failures| {
        failures
            .into_iter()
            .map(|failure| {
                Diagnostic::error(
                    DiagnosticCode::K1001,
                    format!("LBM 0.2 verifier rejected the generated binary: {failure}"),
                    None,
                )
            })
            .collect::<Vec<_>>()
    })?;
    if verified.report().module_hash != module.evidence_binding.module_hash {
        return Err(vec![Diagnostic::error(
            DiagnosticCode::K1001,
            "verifier module_hash disagrees with evidence binding",
            None,
        )]);
    }

    Ok(ScLoweringResult {
        binary,
        module,
        semantic_contract_hash: contract_hash,
        non_executing_metadata: lowerer.non_executing_metadata,
    })
}

impl Lowerer {
    fn reject(&mut self, code: DiagnosticCode, message: impl Into<String>, span: Option<Span>) {
        self.diagnostics
            .push(Diagnostic::error(code, message, span));
    }
}

/// Obtain a correctly typed `EvidenceBinding` placeholder without naming the
/// unexported `lbm_sc_core::types::EvidenceBinding` type. `lbm_sc_core` exposes
/// the canonical encoders through `encode_module` / `compute_evidence_binding`;
/// we seed a minimal canonical `LBM02SC` binary, decode it to obtain a typed
/// binding, then immediately overwrite it with the real binding computed by
/// `compute_evidence_binding` for the lowered module.
fn seed_module() -> Result<ScModule, ScError> {
    const MODULE_HASH_DOMAIN: &str = "LBM02SC-MODULE-V0.1";
    let empty_contract = SemanticContract {
        ksir_hash: [0u8; 32],
        semantic_type_registry: Vec::new(),
        harmony_relations: Vec::new(),
        harmony_constraints: Vec::new(),
        provenance: Vec::new(),
        authority: Vec::new(),
    };
    let contract_bytes = canonical_contract_bytes(&empty_contract)?;
    let contract_hash = semantic_contract_hash(&empty_contract)?;

    let mut header = vec![0u8; 40]; // empty name (u32), zero hash (32), entry 0 (u32)
    header[0..4].copy_from_slice(&0u32.to_le_bytes());
    let mut functions = Vec::with_capacity(28);
    functions.extend_from_slice(&1u32.to_le_bytes()); // one function
    functions.extend_from_slice(&0u32.to_le_bytes()); // empty name
    functions.extend_from_slice(&0u32.to_le_bytes()); // no params
    functions.extend_from_slice(&0u32.to_le_bytes()); // no returns
    functions.extend_from_slice(&1u32.to_le_bytes()); // one block
    functions.extend_from_slice(&0u32.to_le_bytes()); // no block input types
    functions.extend_from_slice(&0u32.to_le_bytes()); // no instructions

    let mut content = vec![
        (SECTION_HEADER, header),
        (SECTION_TYPE_TABLE, 0u32.to_le_bytes().to_vec()),
        (SECTION_CONSTANT_POOL, 0u32.to_le_bytes().to_vec()),
        (SECTION_FUNCTIONS, functions),
        (SECTION_SEMANTIC_CONTRACT, contract_bytes),
        (SECTION_BUDGET, vec![0u8; 48]),
        (SECTION_EFFECTS, vec![0u8; 12]),
    ];
    let module_hash = sha256_domain(MODULE_HASH_DOMAIN, &encode_sections(&content)?);
    let mut binding = Vec::with_capacity(96);
    binding.extend_from_slice(&[0u8; 32]);
    binding.extend_from_slice(&contract_hash);
    binding.extend_from_slice(&module_hash);
    content.push((SECTION_EVIDENCE_BINDING, binding));

    let mut binary = Vec::new();
    binary.extend_from_slice(MAGIC);
    let version = FORMAT_VERSION.as_bytes();
    binary.push(u8::try_from(version.len()).map_err(|_| ScError::LengthOverflow)?);
    binary.extend_from_slice(version);
    binary.extend_from_slice(&ABI_VERSION.to_le_bytes());
    binary.extend_from_slice(&encode_sections(&content)?);
    decode_module(&binary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use knot_ksir::{BudgetSpec, KsirHeader};

    fn minimal_ksir(target_abi: u16) -> KsirModule {
        KsirModule {
            header: KsirHeader {
                ksir_version: knot_ksir::KSIR_VERSION.to_string(),
                module_id: "test.stage_a".to_string(),
                source_hash: "00".repeat(32),
                target_abi,
            },
            effects: 0,
            capabilities: Vec::new(),
            budget: BudgetSpec::default(),
            materials: Vec::new(),
            symbols: Vec::new(),
            meanings: Vec::new(),
            relations: Vec::new(),
            constraints: Vec::new(),
            functions: Vec::new(),
        }
    }

    #[test]
    fn seed_module_is_a_canonical_typed_binding() {
        let module = seed_module().expect("canonical seed");
        assert_eq!(
            module.evidence_binding,
            compute_evidence_binding(&module).unwrap()
        );
        let bytes = encode_module(&module).unwrap();
        assert!(bytes.starts_with(MAGIC));
        assert_eq!(decode_module(&bytes).unwrap(), module);
    }

    #[test]
    fn lower_stage_a_rejects_wrong_abi() {
        let harmony = knot_harmony::verify(&minimal_ksir(1));
        let errors = lower_stage_a(&minimal_ksir(1), &harmony, &ScLoweringContext::default())
            .expect_err("ABI 1 must be rejected");
        assert!(errors.iter().any(|d| d.code == DiagnosticCode::K301));
    }

    #[test]
    fn lower_stage_a_rejects_non_valid_harmony() {
        let ksir = minimal_ksir(ABI_VERSION);
        let mut harmony = knot_harmony::verify(&ksir);
        harmony.passed = false;
        let errors = lower_stage_a(&ksir, &harmony, &ScLoweringContext::default())
            .expect_err("non-Valid Harmony must be rejected");
        assert!(errors.iter().any(|d| d.code == DiagnosticCode::K704));
    }
}
