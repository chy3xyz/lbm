# ADR-013: Production execution engine — interpreter only, WASM is diagnostic

Status: accepted (P0-3)

## Context

LBM has two ways to execute a verified module:

1. the **reference interpreter** (`lbm-interpreter` / `lbm-runtime`): complete
   LBM 0.1 semantics — checked arithmetic, SHA-256, bytes, capability calls
   through `CapabilityHost`, output limits, deterministic fuel-only metering,
   bounded loops, internal calls, opt-in wall-clock guard;
2. the **numeric WASM backend** (`lbm-wasm`): translates the closed numeric
   fragment (pure `u64`/`bool`, no bytes, no hash, no capabilities) into a
   standalone WASM 1.0 module. It has no fuel or memory metering, no capability
   channel and is validated only by differential execution under Node.js in
   tests; it accepts no untrusted module that did not already verify.

P0-3 required a decision: integrate a Rust WASM engine with metering for
untrusted code, or state explicitly which engine is production.

## Decision

**The reference interpreter, driven through `lbm-runtime`, is the only
production execution engine of LBM 0.1.** `lbm-wasm` is a **diagnostic and
research backend** for differential testing of pure numeric functions. It is
not shipped as an execution path for untrusted code, has no metering, no
capability access and is not covered by the verifier→runtime trust chain.

Concretely:

* `lbm-wasm` module docs, `WASM-0.1.md` and the README table label it
  diagnostic-only. `emit_wasm` accepts only `VerifiedModule` and pure numeric
  functions; nothing in `lbm-runtime` or `lbm-cli run` calls it.
* Fuel is the deterministic production deadline (ADR-010). Production resource
  limits are enforced by the interpreter: fuel, memory, input/output size,
  output emissions, capability quota, plus the optional wall-clock guard.
* Embedders that need OS-level isolation run the interpreter in a sandboxed
  process/container under the host's own controls; LBM itself claims no
  micro-architectural or side-channel isolation (trust-model.md).
* A future metered engine (Rust WASM runtime with fuel/memory instrumentation
  plus capability imports, or a native JIT) would require a new ADR, must
  preserve exact interpreter semantics and budgets, and must pass the full
  conformance suite plus the differential tests. Until then no WASM artifact
  is a production deliverable.

## Consequences

* One semantics reference: the interpreter defines behaviour; WASM parity is
  asserted only for the numeric fragment in `tests/suite/tests/wasm.rs`.
* Performance work (P1-4) targets the interpreter; if benchmarks later justify
  a faster engine, that is a new decision with metering requirements attached.
* Users asking "can I run this in a WASM sandbox?" get an explicit answer:
  use the interpreter in an OS sandbox; `lbm wasm` output is for testing and
  inspection only.

## Alternatives considered

* **Adopt a Rust WASM engine with fuel metering now.** Rejected for 0.1:
  integrating a third-party engine (wasmi/wasmtime-class) would add a large
  dependency and TCB surface, cannot express capability calls or bytes
  without a host ABI that does not exist, and still would not implement LBM
  trap codes, bounded loops or LBM budgets natively. Cost outweighs benefit
  while the interpreter meets the pilot workload.
* **Remove `lbm-wasm`.** Rejected: the differential tests caught interpreter
  semantic bugs during 0.1.1 and are cheap to keep; documented as diagnostic
  it poses no product risk.
* **Leave the status ambiguous.** Rejected: an embedder could mistake the WASM
  output for a sandboxed production engine, which is exactly the risk P0-3
  named.
