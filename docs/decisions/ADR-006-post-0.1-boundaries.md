# ADR-006: Post-0.1 boundary subsystems — proof, SCP, registry, WASM, fuzz

* Status: accepted
* Date: 2026-12-17
* Scope: `lbm-proof`, `lbm-scp`, `lbm-registry`, `lbm-wasm`, `lbm-fuzz`
* Specs: `docs/specification/{PROOF,SCP,REGISTRY,WASM,FUZZ}-0.1.md`

## Context

The 0.1 workspace covered the core pipeline (IR, binary, parser,
canonicalizer, verifier, runtime, evidence). The remaining trust-sensitive
areas each needed an explicit boundary that preserves the core principle:
AI can create programs, but cannot decide its own permissions and cannot prove
itself trustworthy. In particular:

* users want formal statements about verified modules without letting proofs
  replace verification;
* agents need to exchange modules with requests/evidence without those
  requests or evidence becoming grants;
* a module store must not let a cached "accepted" record bypass the
  receiver's own policy;
* alternative execution backends must not become a verification shortcut;
* untrusted-byte entry points need continuous regression evidence.

## Decision

Each subsystem is its own crate with its own input boundary and a written
specification; none of them is allowed to mint authority or to replace
`lbm-verifier`:

1. **`lbm-proof` (descriptive proofs).** Consumes only `VerifiedModule`,
   proves one listed property on pure closed numeric functions using interval
   analysis, bounded enumeration through the real interpreter, or SMT-LIB2
   export. `ProofRecord` digests are re-verified by re-running the engine;
   the verifier never consumes proof records. Bounded results are explicitly
   scoped to the domain; SMT scripts are solved externally.
2. **`lbm-scp` (capsule exchange).** A deterministic container of canonical
   modules + capability *requests* + opaque evidence *references*. Decode
   checks structure/hashes only; `accept` re-parses, requires canonical bytes,
   checks metadata against bytes, and runs the **receiver's** verifier and
   policy. A detached Ed25519 envelope proves origin/integrity only and is
   optional unless the receiver configures a trusted signer. Composition
   creates a fresh capsule with a new id that must be accepted again.
3. **`lbm-registry` (store + audit).** Content-addressed by `ModuleHash`,
   logical `(module_id, version)` pinned to one hash, unique names, append-only
   verification records with self-checking digests (not signatures),
   revocation retained for audit and excluded from queries. `instantiate`
   ignores stored records and re-verifies under the caller's policy before
   returning `VerifiedModule`. Persistence is a deterministic image plus
   per-hash canonical object copies; decode re-validates every invariant.
4. **`lbm-wasm` (differential backend).** Translates only pure `u64`/`bool`
   numeric functions (`CONST.U64`, arithmetic/comparison, bounded loops,
   branches/return/trap) from a `VerifiedModule` into a standalone WASM 1.0
   binary exporting `run` and a `trap` global. Capabilities, hashing and byte
   values are rejected. Tests validate and execute the output under Node.js
   when available and compare results/trap codes with the interpreter.
5. **`lbm-fuzz` (deterministic campaign).** A dependency-free generator over
   module bytes, capsules and registry images that asserts panic-freedom,
   canonicalization idempotence, encoder/decoder agreement, verifier report
   consistency and container round-trips. Failures carry seed/iteration/input;
   the CLI writes the artifact and a reproduction command. CI runs a 100k
   input campaign in a dedicated job.

## Consequences

* The crate DAG stays acyclic: the new crates sit at the leaves or above the
  verifier (`proof`, `scp`, `registry`, `wasm`, `fuzz`) and add no dependency
  to `lbm-verifier`, `lbm-ir` or `lbm-interpreter`.
* JSON appears only at boundaries (model plans, diagnostics), never as an
  internal representation.
* `lbm-sdk` re-exports proof and model-generation helpers plus the SCP,
  registry and WASM entry types used by the CLI surface. The facade only
  re-exports and composes; it adds no policy, verification or trust logic of
  its own.
* No new third-party dependencies were introduced (Ed25519 and SHA-256 were
  already in use; WASM encoding and fuzzing are hand-written).

## Alternatives considered

* **Put proofs/SCP/registry into `lbm-verifier`** — rejected: it would mix
  descriptive evidence and transport with the trust boundary and enlarge the
  TCB.
* **Let a registry record or capsule signature satisfy verification** —
  rejected outright; both are deliberately re-verified on use.
* **Use `wasmtime`/`wasm-tools` for the WASM backend** — rejected: no new
  dependencies were available offline, and the numeric fragment is small
  enough for a deterministic hand-written encoder that Node can validate.
* **Property-based fuzzing with arbitrary crates** — rejected: the campaign is
  dependency-free and deterministic so it runs identically in CI and locally.
