//! `lbm-verifier`: the independent static verifier.
//!
//! The verifier is the trust boundary. It receives an untrusted canonical
//! module and a host policy, performs every check from scratch and returns
//! either structured diagnostics or a [`VerifiedModule`] token.
//!
//! `VerifiedModule` cannot be constructed outside this crate: its fields are
//! private and the only constructor is `pub(crate)`. A generator therefore can
//! never hand the runtime a "trusted" object.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod cache;
mod checks;

pub use cache::{DEFAULT_CACHE_CAPACITY, VerificationCache};

use std::fmt;

use lbm_canonical::CanonicalModule;
use lbm_core::EffectSet;
use lbm_core::{Diagnostic, Hash256, VERIFIER_VERSION};
use lbm_hash::sha256;
use lbm_ir::CapabilityGrant;

/// Host policy the verifier checks a module against.
///
/// The default policy is deny-by-default: no effects, no capabilities, a small
/// fuel and memory ceiling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyPolicy {
    /// Effect bitset the module may declare and use.
    pub allowed_effects: EffectSet,
    /// Capability grants the module may declare in its CAP table.
    pub allowed_capabilities: Vec<CapabilityGrant>,
    /// Upper bound on the module's declared fuel limit.
    pub max_fuel: u64,
    /// Upper bound on the module's declared memory limit in bytes.
    pub max_memory: u64,
}

impl Default for VerifyPolicy {
    fn default() -> Self {
        Self {
            allowed_effects: EffectSet::PURE,
            allowed_capabilities: Vec::new(),
            max_fuel: 1_000_000,
            max_memory: 1 << 20,
        }
    }
}

impl VerifyPolicy {
    /// Stable content hash of the policy; binds a `VerifiedModule` to the policy
    /// under which it was accepted.
    pub fn hash(&self) -> Hash256 {
        let mut material = String::new();
        material.push_str("LBM-POLICY-V0.1\n");
        material.push_str(&format!(
            "allowed_effects={:016x}\n",
            self.allowed_effects.bits()
        ));
        material.push_str(&format!("max_fuel={}\n", self.max_fuel));
        material.push_str(&format!("max_memory={}\n", self.max_memory));
        let mut capabilities: Vec<String> = self
            .allowed_capabilities
            .iter()
            .map(|grant| {
                format!(
                    "{}|{}|{}|{}|{}|{}|{}|{}",
                    grant.capability_id,
                    grant.resource_id,
                    grant.operation,
                    grant.scope,
                    grant.quota,
                    grant.expiry,
                    grant.delegation_policy,
                    grant.revocation_id
                )
            })
            .collect();
        capabilities.sort();
        for capability in capabilities {
            material.push_str("cap=");
            material.push_str(&capability);
            material.push('\n');
        }
        sha256(material.as_bytes())
    }
}

/// Structured verification result. Never a bare boolean.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationReport {
    /// Hash of the module the report describes.
    pub module_hash: Hash256,
    /// Hash of the policy the module was checked against.
    pub policy_hash: Hash256,
    /// Names of the checks that were run, in execution order.
    pub checks_performed: Vec<&'static str>,
    /// Section layout and instruction encoding check passed.
    pub syntax_valid: bool,
    /// SSA/type check passed.
    pub type_valid: bool,
    /// CFG, dominance and loop-bound check passed.
    pub control_flow_valid: bool,
    /// Effect declaration/usage check passed.
    pub effect_valid: bool,
    /// Capability declaration and policy match check passed.
    pub capability_valid: bool,
    /// Static resource bound check passed.
    pub resource_valid: bool,
    /// Diagnostics collected across all checks.
    pub diagnostics: Vec<Diagnostic>,
}

impl VerificationReport {
    /// True only when every individual check flag is true.
    pub fn accepted(&self) -> bool {
        self.syntax_valid
            && self.type_valid
            && self.control_flow_valid
            && self.effect_valid
            && self.capability_valid
            && self.resource_valid
            && self.diagnostics.is_empty()
    }
}

impl fmt::Display for VerificationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "module_hash: {}", self.module_hash)?;
        writeln!(f, "policy_hash: {}", self.policy_hash)?;
        for check in &self.checks_performed {
            writeln!(f, "performed: {check}")?;
        }
        writeln!(f, "syntax:      {}", flag(self.syntax_valid))?;
        writeln!(f, "types:       {}", flag(self.type_valid))?;
        writeln!(f, "controlflow: {}", flag(self.control_flow_valid))?;
        writeln!(f, "effects:     {}", flag(self.effect_valid))?;
        writeln!(f, "capabilities:{}", flag(self.capability_valid))?;
        writeln!(f, "resources:   {}", flag(self.resource_valid))?;
        if self.diagnostics.is_empty() {
            writeln!(f, "diagnostics: none")?;
        } else {
            writeln!(f, "diagnostics:")?;
            for diagnostic in &self.diagnostics {
                writeln!(f, "  - {diagnostic}")?;
            }
        }
        Ok(())
    }
}

fn flag(value: bool) -> &'static str {
    if value { "PASS" } else { "FAIL" }
}

/// Execution permit issued by the verifier. Cannot be constructed outside this
/// crate, so untrusted code cannot forge one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedModule {
    module: CanonicalModule,
    report: VerificationReport,
    policy_hash: Hash256,
}

impl VerifiedModule {
    pub(crate) fn new(
        module: CanonicalModule,
        report: VerificationReport,
        policy_hash: Hash256,
    ) -> Self {
        Self {
            module,
            report,
            policy_hash,
        }
    }

    /// The canonical module this token was issued for.
    pub fn module(&self) -> &CanonicalModule {
        &self.module
    }

    /// The full verification report backing this token.
    pub fn report(&self) -> &VerificationReport {
        &self.report
    }

    /// Policy hash bound into this token.
    pub fn policy_hash(&self) -> Hash256 {
        self.policy_hash
    }

    /// Module hash of the verified module.
    pub fn module_hash(&self) -> Hash256 {
        self.module.module_hash()
    }

    /// Verifier version string recorded in the token.
    pub fn verifier_version(&self) -> &'static str {
        VERIFIER_VERSION
    }
}

/// Rejection carries the full report so callers can display diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationError {
    /// Report describing which checks failed and why.
    pub report: VerificationReport,
}

impl VerificationError {
    /// Diagnostics from the failed verification.
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.report.diagnostics
    }
}

impl fmt::Display for VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "module rejected by verifier ({} diagnostics)",
            self.report.diagnostics.len()
        )?;
        for diagnostic in &self.report.diagnostics {
            write!(f, "\n  - {diagnostic}")?;
        }
        Ok(())
    }
}

impl std::error::Error for VerificationError {}

/// Run every static check on a canonical module under `policy`.
pub fn verify(
    module: &CanonicalModule,
    policy: &VerifyPolicy,
) -> Result<VerifiedModule, VerificationError> {
    let policy_hash = policy.hash();

    let syntax = checks::syntax_checks(module);
    let types = checks::type_checks(module);
    let control_flow = checks::cfg_checks(module);
    let effects = checks::effect_checks(module, policy);
    let capabilities = checks::capability_checks(module, policy);
    let resources = checks::resource_checks(module, policy);

    let report = VerificationReport {
        module_hash: module.module_hash(),
        policy_hash,
        checks_performed: vec![
            "syntax",
            "types",
            "control_flow_ssa",
            "effects",
            "capabilities",
            "resources",
        ],
        syntax_valid: syntax.is_empty(),
        type_valid: types.is_empty(),
        control_flow_valid: control_flow.is_empty(),
        effect_valid: effects.is_empty(),
        capability_valid: capabilities.is_empty(),
        resource_valid: resources.is_empty(),
        diagnostics: syntax
            .into_iter()
            .chain(types)
            .chain(control_flow)
            .chain(effects)
            .chain(capabilities)
            .chain(resources)
            .collect(),
    };

    if report.accepted() {
        Ok(VerifiedModule::new(module.clone(), report, policy_hash))
    } else {
        Err(VerificationError { report })
    }
}
