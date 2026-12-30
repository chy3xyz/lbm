//! Canonical encoding and domain-separated hashing of the semantic contract.

use sha2::{Digest, Sha256};

use crate::reader::{Reader, Writer};
use crate::types::{
    AuthorityEntry, HarmonyConstraint, HarmonyEvidence, HarmonyStatus, MAX_CONTRACT_ENTRIES,
    MAX_SECTION_BYTES, ProvenanceEntry, ScError, ScHash, SemanticContract, SemanticDomain,
    SemanticTypeEntry,
};

/// Domain label for value hashes.
pub(crate) const VALUE_HASH_DOMAIN: &str = "LBM02SC-VALUE-V0.1";
/// Domain label for module hashes.
pub(crate) const MODULE_HASH_DOMAIN: &str = "LBM02SC-MODULE-V0.1";
/// Domain label for semantic contract hashes.
pub(crate) const CONTRACT_HASH_DOMAIN: &str = "LBM02SC-CONTRACT-V0.1";
/// Domain label for output digests.
pub(crate) const OUTPUTS_HASH_DOMAIN: &str = "LBM02SC-OUTPUTS-V0.1";

/// `SHA256(label.as_bytes() || payload)` with no length prefix or padding.
pub fn sha256_domain(label: &str, payload: &[u8]) -> ScHash {
    let mut hasher = Sha256::new();
    hasher.update(label.as_bytes());
    hasher.update(payload);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Lowercase hexadecimal representation of a 32-byte hash.
pub fn hex_hash(hash: &ScHash) -> String {
    hex::encode(hash)
}

/// Canonical deterministic byte encoding of a [`SemanticContract`].
pub fn canonical_contract_bytes(contract: &SemanticContract) -> Result<Vec<u8>, ScError> {
    let mut w = Writer::with_capacity(256);
    w.hash(&contract.ksir_hash, MAX_SECTION_BYTES)?;

    check_count(contract.semantic_type_registry.len())?;
    w.u32_le(
        u32::try_from(contract.semantic_type_registry.len()).map_err(|_| ScError::LimitExceeded)?,
        MAX_SECTION_BYTES,
    )?;
    for entry in &contract.semantic_type_registry {
        w.string(&entry.node_id, MAX_SECTION_BYTES)?;
        let domain = match entry.domain {
            SemanticDomain::Material => 1u8,
            SemanticDomain::Symbol => 2u8,
            SemanticDomain::Meaning => 3u8,
        };
        w.byte(domain, MAX_SECTION_BYTES)?;
        w.string(&entry.type_id, MAX_SECTION_BYTES)?;
        w.u32_le(entry.type_index, MAX_SECTION_BYTES)?;
    }

    check_count(contract.harmony_relations.len())?;
    w.u32_le(
        u32::try_from(contract.harmony_relations.len()).map_err(|_| ScError::LimitExceeded)?,
        MAX_SECTION_BYTES,
    )?;
    for rel in &contract.harmony_relations {
        w.string(&rel.relation_id, MAX_SECTION_BYTES)?;
        w.string(&rel.kind, MAX_SECTION_BYTES)?;
        w.string_vec(&rel.endpoints, MAX_SECTION_BYTES)?;
        w.byte(status_tag(rel.status), MAX_SECTION_BYTES)?;
        w.string(&rel.evidence, MAX_SECTION_BYTES)?;
        w.opt_span(&rel.span, MAX_SECTION_BYTES)?;
    }

    check_count(contract.harmony_constraints.len())?;
    w.u32_le(
        u32::try_from(contract.harmony_constraints.len()).map_err(|_| ScError::LimitExceeded)?,
        MAX_SECTION_BYTES,
    )?;
    for c in &contract.harmony_constraints {
        w.string(&c.expression, MAX_SECTION_BYTES)?;
        w.byte(status_tag(c.status), MAX_SECTION_BYTES)?;
        w.opt_span(&c.span, MAX_SECTION_BYTES)?;
    }

    check_count(contract.provenance.len())?;
    w.u32_le(
        u32::try_from(contract.provenance.len()).map_err(|_| ScError::LimitExceeded)?,
        MAX_SECTION_BYTES,
    )?;
    for p in &contract.provenance {
        w.string(&p.node_id, MAX_SECTION_BYTES)?;
        w.string(&p.origin, MAX_SECTION_BYTES)?;
        w.opt_span(&p.span, MAX_SECTION_BYTES)?;
    }

    check_count(contract.authority.len())?;
    w.u32_le(
        u32::try_from(contract.authority.len()).map_err(|_| ScError::LimitExceeded)?,
        MAX_SECTION_BYTES,
    )?;
    for a in &contract.authority {
        w.string(&a.node_id, MAX_SECTION_BYTES)?;
        w.string(&a.declared, MAX_SECTION_BYTES)?;
        w.opt_string(&a.authorized_by, MAX_SECTION_BYTES)?;
    }

    Ok(w.into_bytes())
}

/// Fail-closed canonical decoder for `SemanticContract`; rejects trailing bytes.
pub(crate) fn decode_contract_bytes(bytes: &[u8]) -> Result<SemanticContract, ScError> {
    let mut r = Reader::new(bytes);
    let ksir_hash = r.hash()?;

    let registry_count = r.bounded_count(MAX_CONTRACT_ENTRIES)?;
    let mut semantic_type_registry = Vec::with_capacity(registry_count);
    for _ in 0..registry_count {
        let node_id = r.string()?;
        let domain = match r.byte()? {
            1 => SemanticDomain::Material,
            2 => SemanticDomain::Symbol,
            3 => SemanticDomain::Meaning,
            _ => return Err(ScError::InvalidDomain),
        };
        let type_id = r.string()?;
        let type_index = r.u32_le()?;
        semantic_type_registry.push(SemanticTypeEntry {
            node_id,
            domain,
            type_id,
            type_index,
        });
    }

    let relation_count = r.bounded_count(MAX_CONTRACT_ENTRIES)?;
    let mut harmony_relations = Vec::with_capacity(relation_count);
    for _ in 0..relation_count {
        let relation_id = r.string()?;
        let kind = r.string()?;
        let endpoints = r.string_vec(MAX_CONTRACT_ENTRIES)?;
        let status = decode_status(r.byte()?)?;
        let evidence = r.string()?;
        let span = r.opt_span()?;
        harmony_relations.push(HarmonyEvidence {
            relation_id,
            kind,
            endpoints,
            status,
            evidence,
            span,
        });
    }

    let constraint_count = r.bounded_count(MAX_CONTRACT_ENTRIES)?;
    let mut harmony_constraints = Vec::with_capacity(constraint_count);
    for _ in 0..constraint_count {
        let expression = r.string()?;
        let status = decode_status(r.byte()?)?;
        let span = r.opt_span()?;
        harmony_constraints.push(HarmonyConstraint {
            expression,
            status,
            span,
        });
    }

    let provenance_count = r.bounded_count(MAX_CONTRACT_ENTRIES)?;
    let mut provenance = Vec::with_capacity(provenance_count);
    for _ in 0..provenance_count {
        let node_id = r.string()?;
        let origin = r.string()?;
        let span = r.opt_span()?;
        provenance.push(ProvenanceEntry {
            node_id,
            origin,
            span,
        });
    }

    let authority_count = r.bounded_count(MAX_CONTRACT_ENTRIES)?;
    let mut authority = Vec::with_capacity(authority_count);
    for _ in 0..authority_count {
        let node_id = r.string()?;
        let declared = r.string()?;
        let authorized_by = r.opt_string()?;
        authority.push(AuthorityEntry {
            node_id,
            declared,
            authorized_by,
        });
    }

    r.finish()?;
    Ok(SemanticContract {
        ksir_hash,
        semantic_type_registry,
        harmony_relations,
        harmony_constraints,
        provenance,
        authority,
    })
}

/// Domain-separated canonical hash of a [`SemanticContract`].
pub fn semantic_contract_hash(contract: &SemanticContract) -> Result<ScHash, ScError> {
    Ok(sha256_domain(
        CONTRACT_HASH_DOMAIN,
        &canonical_contract_bytes(contract)?,
    ))
}

fn status_tag(status: HarmonyStatus) -> u8 {
    match status {
        HarmonyStatus::Valid => 1,
        HarmonyStatus::Invalid => 2,
        HarmonyStatus::Undetermined => 3,
    }
}

fn decode_status(tag: u8) -> Result<HarmonyStatus, ScError> {
    match tag {
        1 => Ok(HarmonyStatus::Valid),
        2 => Ok(HarmonyStatus::Invalid),
        3 => Ok(HarmonyStatus::Undetermined),
        _ => Err(ScError::InvalidStatus),
    }
}

fn check_count(count: usize) -> Result<(), ScError> {
    if count > MAX_CONTRACT_ENTRIES {
        return Err(ScError::LimitExceeded);
    }
    Ok(())
}
