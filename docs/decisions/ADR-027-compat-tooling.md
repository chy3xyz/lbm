# ADR-027: Forward-compatibility tooling without a 0.1 format change

Status: accepted (scope decision) — P2-6 analysis layer; does not close a format revision

## Context

P2-6 in `docs/ROADMAP-production.md` asks for optional-tag skipping, feature
negotiation and migration tooling so future minor versions can add tags without
breaking older readers. ADR-022 deferred it because 0.1 rejects unknown TLV
tags and section types **by design**, and the binary layout is frozen; a format
revision would change pinned module hashes and the trust boundary.

The 0.1 container already reserves `TLV_FLAG_CRITICAL` (bit 0) as the
"must-understand" signal, and `SectionType`/`ModuleVersion`/`ABI_VERSION` carry
enough framing information to reason about compatibility. What is missing is a
read-only way to *classify* a module's unknowns and state how a 0.1 reader would
treat them, before any format decision is made.

## Decision

Add `lbm-compat`, an **opt-in, read-only analysis tool**, as a preparatory step
for P2-6. It decodes container framing without enforcing the 0.1 version gate
and provides:

1. **inspect** — enumerate sections and top-level TLVs; classify each as known
   or unknown against the canonical codec's tag sets; validate bounds, section
   hashes and TLV framing;
2. **negotiate** — decide `compatible`, `skippable` (unknowns exist but are
   non-critical under a `skip_optional` policy) or `incompatible` (version/ABI/
   schema mismatch, or any critical unknown); the default `reject` policy
   fails closed on every unknown;
3. **migration check** — report whether a module can be projected to a
   0.1-clean form (all unknowns non-critical) or needs a format revision.

The `lbm-compat-report/1` campaign runs the five committed fixtures under the
strict policy (all `compatible`) and four synthetic future-module cases under
`skip_optional` (clean, unknown-optional, unknown-critical, unknown-section),
demonstrating all three negotiation outcomes and fail-closed behaviour on
critical unknowns.

**This ADR does not change the binary format.** The reference parser, verifier,
canonical codec, module hashes and pinned fixtures are untouched. Unknown tags
are still rejected by the normal `lbm` path. No unknown tag is made executable.

## Consequences

* P2-6 in the roadmap is annotated: analysis/navigation tooling exists, but the
  row stays **Deferred** because the actual format revision (optional-tag
  skipping in the parser, feature negotiation wire format, byte-rewriting
  migration) is still required.
* `lbm-compat` is a separate crate; it cannot weaken the verifier because it
  never feeds bytes into it and never mutates a module.
* Nested TLVs (inside graph functions, blocks, instructions, type entries and
  capability grants) are intentionally treated as opaque: classifying them
  would duplicate the canonical codec and risk drift. Only top-level TLVs per
  section and section types are classified.
* The `skip_optional` policy is advisory — it reports what a future reader
  *could* do; it is not a promise that the current 0.1 reader will skip anything.

## Alternatives

* *Modify the 0.1 parser to skip unknown non-critical TLVs now.* Rejected:
  changes accepted-module sets and module hashes without a format revision and
  a fresh security review; violates the frozen 0.1 layout.
* *Do nothing until a future format revision.* Rejected: leaves no way to
  inventory what a future reader would encounter or to test the critical-flag
  policy before committing to a wire change.
* *Rewrite bytes to migrate modules.* Deferred: producing a 0.1-clean module
  changes its hash and requires re-verification and re-signing; that belongs to
  the future format-revision ADR, not this analysis layer.

## References

* [ADR-022](ADR-022-p2-deferred.md) — P2-6 deferral and format-revision requirement
* [BINARY-0.1.md](../specification/BINARY-0.1.md) — frozen container layout and `TLV_FLAG_CRITICAL`
* [ROADMAP-production.md](../ROADMAP-production.md) — P2-6
* [COMPAT.md](../guide/COMPAT.md) — runbook
