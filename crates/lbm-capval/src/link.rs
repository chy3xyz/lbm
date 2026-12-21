//! Component linker for the 0.2 capability-values draft.
//!
//! A component is a root module plus the transitive closure of modules its
//! imports pin. Each import names `(proto_hash, exported function)`; the
//! linker resolves the name inside the pinned module, rejects missing or
//! non-exported targets, verifies every reachable module against the host
//! policy with its resolved import signatures, and returns the modules in
//! canonical link order (root first, then depth-first in import order).
//!
//! Because an import pins a SHA-256 hash of the target module's canonical
//! encoding, a cycle would require a hash fixed point, which is not
//! constructible in practice. The linker still detects cycles defensively and
//! fails closed with `IMPORT_CYCLE` if one is ever presented.

use std::collections::BTreeMap;
use std::fmt;

use lbm_core::Hash256;
use lbm_hash::sha256;

use crate::MAX_COMPONENT_MODULES;
use crate::codec::encode;
use crate::codes::*;
use crate::ir::{ImportSig, PrototypeModule};
use crate::verify::{Policy, verify_with_imports};

/// Resolved import edge inside a linked module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportLink {
    /// Index into the module's import table.
    pub import: usize,
    /// Index of the target module in [`LinkedComponent::modules`].
    pub target_module: usize,
    /// Index of the target function in the target module.
    pub target_function: u32,
}

/// A module in a linked component together with its resolved import edges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkedModule {
    /// Prototype hash (`proto_hash`) of the canonical module encoding.
    pub hash: Hash256,
    /// The module itself.
    pub module: PrototypeModule,
    /// Resolved import edges, parallel to `module.imports`.
    pub imports: Vec<ImportLink>,
}

/// A linked component: modules in canonical link order, root first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkedComponent {
    /// Modules in canonical link order; index 0 is the root module.
    pub modules: Vec<LinkedModule>,
}

impl LinkedComponent {
    /// Wrap one module (which must not declare imports) as a single-module
    /// component, used by the single-module interpreter entry.
    pub fn single(module: PrototypeModule) -> Self {
        let hash = proto_hash_of(&module);
        Self {
            modules: vec![LinkedModule {
                hash,
                module,
                imports: Vec::new(),
            }],
        }
    }

    /// The root module (index 0 in canonical link order).
    pub fn root(&self) -> Option<&LinkedModule> {
        self.modules.first()
    }

    /// Resolve one import of one module to `(module index, function index)`.
    pub fn import_target(&self, module: usize, import: usize) -> Option<(usize, u32)> {
        self.modules
            .get(module)?
            .imports
            .get(import)
            .map(|link| (link.target_module, link.target_function))
    }
}

/// One link or verification diagnostic, attributed to a module when known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkDiagnostic {
    /// Stable code (see [`crate::codes`]).
    pub code: &'static str,
    /// Human-readable explanation.
    pub message: String,
    /// Prototype hash of the offending module, when the failure belongs to one.
    pub module: Option<Hash256>,
}

impl fmt::Display for LinkDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.module {
            Some(hash) => write!(f, "{}: {} (module {})", self.code, self.message, hash),
            None => write!(f, "{}: {}", self.code, self.message),
        }
    }
}

impl std::error::Error for LinkDiagnostic {}

/// Prototype hash of a module: SHA-256 over its canonical prototype encoding.
pub fn proto_hash_of(module: &PrototypeModule) -> Hash256 {
    sha256(&encode(module))
}

/// Link `root` with `dependencies` under `policy` and verify every reachable
/// module. Modules that are not reachable from `root` are ignored.
///
/// Structural failures (missing pinned module, missing or non-exported
/// function, hash collision, import cycle) are reported first; when imports
/// resolve, every module in the component is verified with its resolved
/// import signatures and all verifier diagnostics are returned on failure.
pub fn link(
    root: &PrototypeModule,
    dependencies: &[PrototypeModule],
    policy: &Policy,
) -> Result<LinkedComponent, Vec<LinkDiagnostic>> {
    let root_hash = proto_hash_of(root);
    let supplied = 1 + dependencies.len();
    if supplied > MAX_COMPONENT_MODULES {
        return Err(vec![LinkDiagnostic {
            code: LIMIT_EXCEEDED,
            message: format!(
                "component supplies {supplied} modules; the prototype limit is {MAX_COMPONENT_MODULES}"
            ),
            module: None,
        }]);
    }
    let mut modules = Vec::with_capacity(supplied);
    modules.push(root.clone());
    modules.extend(dependencies.iter().cloned());
    let component = resolve_modules(root_hash, &modules)?;

    let mut diagnostics = Vec::new();
    for linked in &component.modules {
        let mut resolution_failed = false;
        let mut sigs: Vec<Option<ImportSig>> = vec![None; linked.module.imports.len()];
        for edge in &linked.imports {
            let target = &component.modules[edge.target_module];
            let Some(function) = target.module.functions.get(edge.target_function as usize) else {
                diagnostics.push(LinkDiagnostic {
                    code: IMPORT_FUNCTION_MISSING,
                    message: format!(
                        "import #{} of module {} resolves to missing function #{}",
                        edge.import, linked.hash, edge.target_function
                    ),
                    module: Some(linked.hash),
                });
                resolution_failed = true;
                continue;
            };
            if let Some(slot) = sigs.get_mut(edge.import) {
                *slot = Some(ImportSig {
                    name: function.name.clone(),
                    params: function.params.clone(),
                    returns: function.returns.clone(),
                    effects: function.effects,
                });
            }
        }
        let mut resolved = Vec::with_capacity(sigs.len());
        for (index, slot) in sigs.into_iter().enumerate() {
            match slot {
                Some(sig) => resolved.push(sig),
                None => diagnostics.push(LinkDiagnostic {
                    code: IMPORT_NOT_RESOLVED,
                    message: format!("import #{index} of module {} did not resolve", linked.hash),
                    module: Some(linked.hash),
                }),
            }
        }
        if resolution_failed {
            continue;
        }
        for diagnostic in verify_with_imports(&linked.module, policy, &resolved) {
            diagnostics.push(LinkDiagnostic {
                code: diagnostic.code,
                message: diagnostic.message,
                module: Some(linked.hash),
            });
        }
    }
    if diagnostics.is_empty() {
        Ok(component)
    } else {
        Err(diagnostics)
    }
}

/// Resolve imports and order modules canonically without running the
/// verifier. Shared by [`link`] and the component codec.
pub(crate) fn resolve_modules(
    root_hash: Hash256,
    modules: &[PrototypeModule],
) -> Result<LinkedComponent, Vec<LinkDiagnostic>> {
    if modules.len() > MAX_COMPONENT_MODULES {
        return Err(vec![LinkDiagnostic {
            code: LIMIT_EXCEEDED,
            message: format!(
                "component has {} modules; the prototype limit is {MAX_COMPONENT_MODULES}",
                modules.len()
            ),
            module: None,
        }]);
    }
    let mut index: BTreeMap<Hash256, &PrototypeModule> = BTreeMap::new();
    for module in modules {
        let hash = proto_hash_of(module);
        match index.get(&hash) {
            Some(existing) if *existing != module => {
                return Err(vec![LinkDiagnostic {
                    code: HASH_COLLISION,
                    message: format!("two different modules share the prototype hash {hash}"),
                    module: Some(hash),
                }]);
            }
            Some(_) => {}
            None => {
                index.insert(hash, module);
            }
        }
    }
    if !index.contains_key(&root_hash) {
        return Err(vec![LinkDiagnostic {
            code: IMPORT_MODULE_MISSING,
            message: format!("component root module {root_hash} is not present"),
            module: Some(root_hash),
        }]);
    }
    let mut state: BTreeMap<Hash256, u8> = BTreeMap::new();
    let mut order: Vec<Hash256> = Vec::new();
    let mut edges: BTreeMap<Hash256, Vec<(usize, Hash256, u32)>> = BTreeMap::new();
    let mut diagnostics = Vec::new();
    visit(
        &root_hash,
        &index,
        &mut state,
        &mut order,
        &mut edges,
        &mut diagnostics,
    );
    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }
    let position: BTreeMap<Hash256, usize> = order
        .iter()
        .enumerate()
        .map(|(index, hash)| (*hash, index))
        .collect();
    let mut linked_modules = Vec::with_capacity(order.len());
    for hash in &order {
        let Some(module) = index.get(hash) else {
            return Err(vec![LinkDiagnostic {
                code: IMPORT_MODULE_MISSING,
                message: format!("module {hash} disappeared during linking"),
                module: Some(*hash),
            }]);
        };
        let resolved = edges.get(hash).cloned().unwrap_or_default();
        let mut links = Vec::with_capacity(resolved.len());
        for (import, target_hash, target_function) in resolved {
            let Some(target_module) = position.get(&target_hash) else {
                return Err(vec![LinkDiagnostic {
                    code: IMPORT_MODULE_MISSING,
                    message: format!(
                        "import #{import} of module {hash} targets unlinked module {target_hash}"
                    ),
                    module: Some(*hash),
                }]);
            };
            links.push(ImportLink {
                import,
                target_module: *target_module,
                target_function,
            });
        }
        linked_modules.push(LinkedModule {
            hash: *hash,
            module: (*module).clone(),
            imports: links,
        });
    }
    Ok(LinkedComponent {
        modules: linked_modules,
    })
}

/// Depth-first resolution from `hash`: records modules in pre-order (importer
/// before the modules it imports) and resolves every import of every reachable
/// module. `state` marks modules visiting (`1`) or finished (`2`) for the
/// defensive cycle check.
fn visit(
    hash: &Hash256,
    index: &BTreeMap<Hash256, &PrototypeModule>,
    state: &mut BTreeMap<Hash256, u8>,
    order: &mut Vec<Hash256>,
    edges: &mut BTreeMap<Hash256, Vec<(usize, Hash256, u32)>>,
    diagnostics: &mut Vec<LinkDiagnostic>,
) {
    match state.get(hash) {
        Some(2) => return,
        Some(_) => {
            diagnostics.push(LinkDiagnostic {
                code: IMPORT_CYCLE,
                message: format!("module {hash} is imported again while it is being linked"),
                module: Some(*hash),
            });
            return;
        }
        None => {}
    }
    let Some(module) = index.get(hash) else {
        return;
    };
    state.insert(*hash, 1);
    order.push(*hash);
    let mut module_edges = Vec::new();
    for (import_index, import) in module.imports.iter().enumerate() {
        let Some(target) = index.get(&import.module) else {
            diagnostics.push(LinkDiagnostic {
                code: IMPORT_MODULE_MISSING,
                message: format!(
                    "module {hash} imports {} from module {}, which is not part of the component",
                    import.function, import.module
                ),
                module: Some(*hash),
            });
            continue;
        };
        let defined = target
            .functions
            .iter()
            .any(|function| function.name == import.function);
        if !defined {
            diagnostics.push(LinkDiagnostic {
                code: IMPORT_FUNCTION_MISSING,
                message: format!(
                    "module {hash} imports function {} which module {} does not define",
                    import.function, import.module
                ),
                module: Some(*hash),
            });
            continue;
        }
        let exported = target.exports.iter().copied().find_map(|export| {
            let function = target.functions.get(export as usize)?;
            (function.name == import.function).then_some(export)
        });
        let Some(target_function) = exported else {
            diagnostics.push(LinkDiagnostic {
                code: IMPORT_NOT_EXPORTED,
                message: format!(
                    "module {hash} imports function {} which module {} does not export",
                    import.function, import.module
                ),
                module: Some(*hash),
            });
            continue;
        };
        module_edges.push((import_index, import.module, target_function));
        visit(&import.module, index, state, order, edges, diagnostics);
    }
    edges.insert(*hash, module_edges);
    state.insert(*hash, 2);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{Constant, Function, Import, Stmt, Type};
    use lbm_core::EffectSet;

    fn tiny(constant: &[u8], imports: Vec<Import>, exports: Vec<u32>) -> PrototypeModule {
        PrototypeModule {
            grants: Vec::new(),
            declared_effects: EffectSet::PURE,
            imports,
            exports,
            functions: vec![
                Function {
                    name: "run".into(),
                    params: vec![Type::U64],
                    returns: vec![Type::Bytes],
                    effects: EffectSet::PURE,
                    body: vec![
                        Stmt::Const {
                            dst: 1,
                            value: Constant::Bytes(constant.to_vec()),
                        },
                        Stmt::Return { values: vec![1] },
                    ],
                },
                Function {
                    name: "helper".into(),
                    params: vec![Type::Bytes],
                    returns: vec![Type::Bytes],
                    effects: EffectSet::PURE,
                    body: vec![Stmt::Return { values: vec![0] }],
                },
            ],
        }
    }

    #[test]
    fn missing_pin_and_export_are_reported() {
        let target = tiny(b"a", Vec::new(), vec![1]);
        let other = tiny(b"b", Vec::new(), vec![1]);
        let policy = Policy::new(EffectSet::ALL, Vec::new());

        // Pinning a hash that is not supplied fails closed.
        let pinned_elsewhere = tiny(
            b"r",
            vec![Import {
                module: proto_hash_of(&other),
                function: "helper".into(),
            }],
            Vec::new(),
        );
        let error = link(&pinned_elsewhere, std::slice::from_ref(&target), &policy)
            .expect_err("pin mismatch");
        assert_eq!(error[0].code, IMPORT_MODULE_MISSING);

        // A function that exists but is not exported is refused.
        let hidden = tiny(b"a", Vec::new(), Vec::new());
        let wants_helper = tiny(
            b"r",
            vec![Import {
                module: proto_hash_of(&hidden),
                function: "helper".into(),
            }],
            Vec::new(),
        );
        let error =
            link(&wants_helper, std::slice::from_ref(&hidden), &policy).expect_err("not exported");
        assert_eq!(error[0].code, IMPORT_NOT_EXPORTED);

        // Unresolved imports are refused by plain verification.
        let diagnostics = crate::verify::verify(&wants_helper, &policy);
        assert!(diagnostics.iter().any(|d| d.code == IMPORT_NOT_RESOLVED));

        // Unreachable supplied modules are ignored; the component has one.
        let linked = link(&target, &[other], &policy).expect("links");
        assert_eq!(linked.modules.len(), 1);
        assert_eq!(
            linked.root().map(|root| root.hash),
            Some(proto_hash_of(&target))
        );
    }

    #[test]
    fn import_cycle_is_rejected_defensively() {
        // With real hashes a cycle needs a SHA-256 fixed point, so the graph
        // is built from synthetic keys to exercise the defensive check.
        let key_a = Hash256::from_bytes([0x11; 32]);
        let key_b = Hash256::from_bytes([0x22; 32]);
        let module_a = tiny(
            b"a",
            vec![Import {
                module: key_b,
                function: "helper".into(),
            }],
            vec![1],
        );
        let module_b = tiny(
            b"b",
            vec![Import {
                module: key_a,
                function: "helper".into(),
            }],
            vec![1],
        );
        let mut index: BTreeMap<Hash256, &PrototypeModule> = BTreeMap::new();
        index.insert(key_a, &module_a);
        index.insert(key_b, &module_b);
        let mut state = BTreeMap::new();
        let mut order = Vec::new();
        let mut edges = BTreeMap::new();
        let mut diagnostics = Vec::new();
        visit(
            &key_a,
            &index,
            &mut state,
            &mut order,
            &mut edges,
            &mut diagnostics,
        );
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, IMPORT_CYCLE);
        assert_eq!(order, vec![key_a, key_b]);
    }
}
