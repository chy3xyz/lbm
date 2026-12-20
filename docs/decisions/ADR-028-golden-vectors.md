# ADR-028: Golden conformance vectors for third-party implementations

Status: accepted (P2-5 in-repository increment) — does not create an external standard

## Context

P2-5 in `docs/ROADMAP-production.md` asks for a conformance suite plus golden
vectors so a third-party LBM implementation can be checked against the
reference without reading this repository's Rust code. ADR-022 deferred P2-5
because an external standardisation process is outside repository control, and
the in-tree suite (`tests/suite/tests/interoperability.rs`) is written as Rust
assertions that a non-Rust implementation cannot consume.

The 0.1 specification under `docs/specification/` defines the wire format,
canonical hashing, verifier checks and execution semantics. What is missing is
a **versioned, language-agnostic data file** with concrete input/expected-output
pairs that an independent implementation can replay mechanically.

## Decision

Add `lbm-vectors`, which generates and verifies `tests/vectors/vectors.json`
(schema `lbm-vectors/1`). The committed JSON file is the deliverable; the crate
only produces it, detects drift and replays it.

Four families cover the observable contract:

1. **parse** — committed `.lbm` bytes in; canonical bytes (identity), domain-
   separated `module_hash`, function names and the section table out. Covers
   all five fixtures: `arithmetic`, `branch`, `division`, `emit`,
   `file-digest`.
2. **plan** — a committed `ProgramPlan` JSON in (embedded in the vector);
   canonical bytes and `module_hash` out. Covers all five committed plans,
   including `timed_digest` and the rejected-at-gateway `agent_exfil` plan.
3. **verify** — `module_ref` plus an explicit JSON policy (effects, grants,
   `max_fuel`, `max_memory`) in; `policy_hash`, `ACCEPTED`/`REJECTED` and the
   sorted set of `DiagCode` names out. Covers the five example acceptances and
   three rejections (missing grants/effects, and a fuel ceiling below the
   declared budget).
4. **execute** — verified module, optional entry function, typed inputs and a
   declared host behaviour (`deny_all`, `local`, `local_file`) in; terminal
   status (`RETURNED`, `TRAPPED(n)`), typed outputs and emitted payloads out.
   Covers arithmetic, both branch directions, division and division-by-zero,
   `sum_to(5)`, `emit` and `file-digest` with fixed host content.

`verify` and `execute` vectors reference modules by `module_ref` instead of
duplicating bytes; a consumer resolves the reference from the `parse`/`plan`
vector. The document is deterministic: keys are ordered, no absolute paths,
`counts` are per family, and `digest` is the SHA-256 of the compact JSON
encoding of the `vectors` array. `lbm-vectors --check` fails when the committed
file differs from a fresh generation; `--replay` re-derives every module from
the document alone and re-runs every verification and execution expectation.

The JSON shapes (typed values, policies, hosts) are pinned by
`value_to_json`/`json_to_value` and `policy_to_json`/`policy_from_json` in the
crate and documented in `docs/guide/GOLDEN-VECTORS.md`; unit tests round-trip
each shape.

## Consequences

- A third-party implementation can test parsing, canonicalization, policy
  hashing, verification diagnostics and execution results from one file
  without linking Rust code.
- The vectors are a **snapshot of the reference implementation's 0.1
  behaviour**, not a specification change. Changing a vector requires
  regenerating and reviewing the digest; policy hashes and module hashes pin
  the exact semantics tested.
- `--check` makes vector drift a CI failure; `--replay` plus tamper tests make
  the committed evidence self-checking.
- P2-5 stays partially delivered: the conformance/golden-vector half is now
  consumable in-tree, while an external standardisation process and a stable
  specification beyond the Architecture Draft remain outside repository
  control (ADR-022).
- The execute host is deliberately declarative (`deny_all`, `local`,
  `local_file` with fixed content) so results do not depend on ambient
  filesystem state.
