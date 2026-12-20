# ADR-022: P2 platform, ecosystem and evolution items deferred beyond 0.1

Status: accepted (scope decision); P2-1, P2-2 and P2-4 superseded by ADR-024/ADR-025/ADR-029

## Context

`docs/ROADMAP-production.md` classifies P2 as platform scale, ecosystem and
long-term evolution work. The production-ready exit criteria cover P0 and P1
items only; P2 items are not blockers for a team pilot or single-organisation
production deployment of the 0.1 reference implementation. Without an explicit
decision, the roadmap's "Open" P2 rows could be mistaken for pending release
gates.

## Decision

P2-1 … P2-6 are **out of scope for the 0.1 production-readiness milestone** and
remain open, tracked as future work. No risk acceptance is required because
none is a release gate for 0.1; they are product/ecosystem expansions rather
than gaps in the 0.1 safety story:

| ID | Item | Why deferred |
|----|------|--------------|
| P2-1 | Registry as a service | Single-host durable registry (ADR-009) covers 0.1; networked multi-tenant service is a separate architecture. **Superseded by ADR-024** for a product-usable single-node service. |
| P2-2 | Brokered capability expansion | 0.1 defines the capability boundary and host hooks; shipping `FILE_WRITE`/`NET_*`/`CLOCK_READ`/`CRYPTO_SIGN` hosts requires platform-specific sandboxing and audit design. **Superseded by ADR-025** for opt-in brokered hosts. |
| P2-3 | Embedding and bindings | CLI, JSON envelope and Rust SDK are the supported surfaces; language bindings, packaging and web rendering are ecosystem work. |
| P2-4 | Capability delegation chains | `delegation_policy` remains an opaque tag; delegation tokens and chain verification are an additive protocol design needing their own ADR. **Superseded by ADR-029** for an additive host-side delegation-token protocol. |
| P2-5 | Interop and standardisation | Golden vectors and conformance tests exist in-tree; an external standardisation process is outside repository control. |
| P2-6 | Forward compatibility and migration | Unknown TLV tags are rejected in 0.1 by design; optional-tag skipping, feature negotiation and migration tooling require a module-format revision and ADR. |

## Consequences

* Roadmap P2 rows are marked "Deferred (ADR-022)" and milestone M3 covers them
  after 0.1 production readiness; P2-4 is listed as open (an earlier roadmap
  edit had mistakenly copied the P1-2 completion text into that row).
* Any proposal to take on a P2 item starts with its own ADR and does not
  silently expand the 0.1 exit criteria.

## Alternatives

* *Treat P2 as release blockers.* Rejected: would block 0.1 production
  readiness indefinitely on platform/ecosystem work unrelated to the 0.1
  threat model.
* *Delete P2 rows.* Rejected: they remain a useful roadmap of expected next
  investments.
