//! KSIR-bound semantic contract construction (H1–H7 evidence, provenance,
//! authority and non-executing metadata).

use knot_diagnostics::{Diagnostic, DiagnosticCode, Span};
use knot_harmony::HarmonyStatus as KnotStatus;
use knot_ksir::HarmonyRelationKind;
use knot_types::SemanticDomain;
use lbm_sc_core::{
    AuthorityEntry, HarmonyConstraint, HarmonyEvidence, HarmonyStatus, ProvenanceEntry, ScSpan,
    ScType, SemanticContract, SemanticDomain as ScDomain, SemanticTypeEntry,
};

use crate::{Lowerer, types};

fn sc_span(span: Span) -> Option<ScSpan> {
    (span.start != 0 || span.end != 0).then_some(ScSpan {
        start: span.start,
        end: span.end,
    })
}

fn sc_status(status: KnotStatus) -> HarmonyStatus {
    match status {
        KnotStatus::Valid => HarmonyStatus::Valid,
        KnotStatus::Invalid => HarmonyStatus::Invalid,
        KnotStatus::Undetermined => HarmonyStatus::Undetermined,
    }
}

fn domain_prefix(domain: SemanticDomain) -> &'static str {
    match domain {
        SemanticDomain::Material => "Material",
        SemanticDomain::Symbol => "Symbol",
        SemanticDomain::Meaning => "Meaning",
    }
}

fn semantic_type_id(domain: SemanticDomain, node_id: &str, type_id: &str) -> String {
    let leaf = if matches!(
        type_id.rsplit('/').next().unwrap_or(""),
        "Unit" | "Bool" | "U64" | "Bytes" | "Hash256"
    ) || type_id.is_empty()
    {
        format!("{}_Node", types::sanitize(node_id))
    } else {
        types::sanitize(type_id)
    };
    format!("{}/{leaf}", domain_prefix(domain))
}

fn relation_kind_tag(kind: HarmonyRelationKind) -> &'static str {
    match kind {
        HarmonyRelationKind::MaterialSymbol => "H4_material_symbol",
        HarmonyRelationKind::SymbolMeaning => "H5_symbol_meaning",
        HarmonyRelationKind::MaterialMeaning => "H6_material_meaning",
        HarmonyRelationKind::CrossSource => "H7_cross_source",
    }
}

impl Lowerer {
    /// Build a `SemanticContract` faithfully from KSIR nodes and Harmony
    /// evidence. Non-`Valid` Harmony results are rejected before emission.
    pub(crate) fn build_contract(&mut self) -> Result<SemanticContract, ()> {
        let ksir = self.ksir.clone();
        let harmony = self.harmony.clone();

        if !harmony.passed || harmony.has_undetermined {
            for (check, status) in &harmony.statuses {
                if *status != KnotStatus::Valid {
                    self.diagnostics.push(Diagnostic::error(
                        DiagnosticCode::K704,
                        format!(
                            "Harmony check {} is {}; executable LBM02SC emission requires Valid",
                            check.as_str(),
                            status.as_str()
                        ),
                        None,
                    ));
                }
            }
            if self.diagnostics.is_empty() {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::K704,
                    "Harmony Sema result is not Valid; refusing to emit an executable module",
                    None,
                ));
            }
            return Err(());
        }
        for (check, status) in &harmony.statuses {
            if *status != KnotStatus::Valid {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::K704,
                    format!(
                        "Harmony check {} is {}; refusing to forge Valid evidence",
                        check.as_str(),
                        status.as_str()
                    ),
                    None,
                ));
                return Err(());
            }
        }

        self.non_executing_metadata.push(format!(
            "module={} ksir_hash={} source_hash={}",
            ksir.header.module_id,
            types::ksir_fingerprint(&ksir),
            ksir.header.source_hash
        ));

        let mut semantic_type_registry = Vec::new();
        for material in &ksir.materials {
            let fields = material
                .properties
                .iter()
                .map(|p| {
                    let ty =
                        self.lower_type(&p.value_type, 1, &mut Vec::new(), Some(material.span))?;
                    Ok((p.property_id.clone(), ty))
                })
                .collect::<Result<Vec<_>, ()>>()?;
            let index = self.register_semantic_node("Material", &material.id.0, fields);
            semantic_type_registry.push(SemanticTypeEntry {
                node_id: material.id.0.clone(),
                domain: ScDomain::Material,
                type_id: semantic_type_id(
                    SemanticDomain::Material,
                    &material.id.0,
                    &material.type_id.0,
                ),
                type_index: index,
            });
            self.non_executing_metadata.push(format!(
                "material {} (type_id={}): state={:?}, effects={:#x}, properties={}",
                material.id.0,
                material.type_id.0,
                material.state,
                material.effects,
                material.properties.len()
            ));
            if let Some(provenance) = &material.provenance {
                self.non_executing_metadata.push(format!(
                    "material {} provenance: source={} description={}",
                    material.id.0, provenance.source, provenance.description
                ));
            }
        }
        for symbol in &ksir.symbols {
            let fields = symbol
                .properties
                .iter()
                .map(|p| {
                    let ty =
                        self.lower_type(&p.value_type, 1, &mut Vec::new(), Some(symbol.span))?;
                    Ok((p.property_id.clone(), ty))
                })
                .collect::<Result<Vec<_>, ()>>()?;
            let index = self.register_semantic_node("Symbol", &symbol.id.0, fields);
            semantic_type_registry.push(SemanticTypeEntry {
                node_id: symbol.id.0.clone(),
                domain: ScDomain::Symbol,
                type_id: semantic_type_id(SemanticDomain::Symbol, &symbol.id.0, &symbol.type_id.0),
                type_index: index,
            });
            self.non_executing_metadata.push(format!(
                "symbol {} (type_id={}): representation={:?} source={:?}",
                symbol.id.0, symbol.type_id.0, symbol.representation, symbol.source
            ));
        }
        for meaning in &ksir.meanings {
            let index = self.register_semantic_node(
                "Meaning",
                &meaning.id.0,
                vec![("scope".into(), ScType::Bytes)],
            );
            semantic_type_registry.push(SemanticTypeEntry {
                node_id: meaning.id.0.clone(),
                domain: ScDomain::Meaning,
                type_id: semantic_type_id(
                    SemanticDomain::Meaning,
                    &meaning.id.0,
                    &meaning.type_id.0,
                ),
                type_index: index,
            });
            self.non_executing_metadata.push(format!(
                "meaning {} (type_id={}): intent={:?} scope={} authority={} conditions={:?}",
                meaning.id.0,
                meaning.type_id.0,
                meaning.intent.goal.description,
                meaning.intent.scope.target.0,
                meaning.authority.as_str(),
                meaning
                    .conditions
                    .iter()
                    .map(|c| c.description.as_str())
                    .collect::<Vec<_>>()
            ));
        }

        // One H1–H7 evidence record per Harmony check, taken from Harmony Sema
        // outcomes and evidence, never fabricated.
        let mut harmony_relations = Vec::new();
        for (check, status) in &harmony.statuses {
            let check_evidence: Vec<_> = harmony
                .evidence
                .iter()
                .filter(|e| e.check == *check)
                .collect();
            let endpoints: Vec<String> = check_evidence.iter().map(|e| e.subject.clone()).collect();
            let evidence = if check_evidence.is_empty() {
                format!(
                    "{}: declared checks evaluated by Harmony Sema",
                    check.as_str()
                )
            } else {
                check_evidence
                    .iter()
                    .map(|e| {
                        format!(
                            "{}:status={}:effect={:#x}:runtime_check={}",
                            e.subject,
                            e.status.as_str(),
                            e.required_effect,
                            e.require_runtime_check
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            let span = harmony
                .diagnostics
                .iter()
                .find(|d| d.check == *check)
                .and_then(|d| d.span)
                .or_else(|| {
                    ksir.relations
                        .iter()
                        .find(|r| relation_kind_tag(r.kind).starts_with(check.as_str()))
                        .map(|r| r.span)
                });
            harmony_relations.push(HarmonyEvidence {
                relation_id: format!("check.{}", check.as_str()),
                kind: check.as_str().to_string(),
                endpoints,
                status: sc_status(*status),
                evidence,
                span: span.and_then(sc_span),
            });
        }

        // Declared KSIR relations, preserving their mapping/condition text as
        // non-executing evidence.
        for relation in &ksir.relations {
            let declared_status = harmony
                .relation_statuses
                .iter()
                .find(|(id, _)| id == &relation.id)
                .map(|(_, status)| *status)
                .unwrap_or(KnotStatus::Valid);
            if declared_status != KnotStatus::Valid {
                self.diagnostics.push(Diagnostic::error(
                    DiagnosticCode::K704,
                    format!(
                        "relation {} has {} status; refusing to emit Valid evidence",
                        relation.id.0,
                        declared_status.as_str()
                    ),
                    Some(relation.span),
                ));
                return Err(());
            }
            harmony_relations.push(HarmonyEvidence {
                relation_id: format!("relation.{}", relation.id.0),
                kind: relation_kind_tag(relation.kind).to_string(),
                endpoints: vec![relation.source.0.clone(), relation.target.0.clone()],
                status: HarmonyStatus::Valid,
                evidence: relation.mapping.rule.clone(),
                span: sc_span(relation.span),
            });
            self.non_executing_metadata.push(format!(
                "harmony {} {} -> {} ({})",
                relation.kind.as_str(),
                relation.source.0,
                relation.target.0,
                relation.mapping.rule
            ));
        }

        let harmony_constraints = ksir
            .constraints
            .iter()
            .map(|constraint| {
                self.non_executing_metadata.push(format!(
                    "constraint {} subject={} required_effect={:#x} required_capability={:?} condition={:?} mandatory={}",
                    constraint.id.0,
                    constraint.subject.0,
                    constraint.required_effect,
                    constraint.required_capability,
                    constraint.condition,
                    constraint.mandatory
                ));
                HarmonyConstraint {
                    expression: format!(
                        "{}: subject={} effect={:#x} capability={:?} mandatory={}",
                        constraint.id.0,
                        constraint.subject.0,
                        constraint.required_effect,
                        constraint.required_capability,
                        constraint.mandatory
                    ),
                    status: HarmonyStatus::Valid,
                    span: sc_span(constraint.span),
                }
            })
            .collect();

        let provenance = ksir
            .materials
            .iter()
            .filter_map(|material| {
                material.provenance.as_ref().map(|p| ProvenanceEntry {
                    node_id: material.id.0.clone(),
                    origin: format!("{}: {}", p.source, p.description),
                    span: sc_span(material.span),
                })
            })
            .chain(ksir.meanings.iter().map(|meaning| ProvenanceEntry {
                node_id: meaning.id.0.clone(),
                origin: format!("declared intent: {}", meaning.intent.goal.description),
                span: sc_span(meaning.span),
            }))
            .chain(std::iter::once(ProvenanceEntry {
                node_id: ksir.header.module_id.clone(),
                origin: format!("ksir_hash={}", types::ksir_fingerprint(&ksir)),
                span: None,
            }))
            .collect();

        let authority = ksir
            .meanings
            .iter()
            .map(|meaning| AuthorityEntry {
                node_id: meaning.id.0.clone(),
                declared: meaning.authority.as_str().to_string(),
                authorized_by: None,
            })
            .collect();

        for capability in &ksir.capabilities {
            self.non_executing_metadata.push(format!(
                "capability {}: operation={} resource={} authorization_source={}",
                capability.id,
                capability.operation,
                capability.resource,
                capability.authorization_source
            ));
        }

        Ok(SemanticContract {
            ksir_hash: knot_ksir::ksir_hash(&ksir),
            semantic_type_registry,
            harmony_relations,
            harmony_constraints,
            provenance,
            authority,
        })
    }
}
