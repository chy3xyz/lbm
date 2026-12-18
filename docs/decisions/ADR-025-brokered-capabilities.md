# ADR-025: opt-in brokered capability extension

Status: Accepted (2026-12-18) · Supersedes the host portion of ADR-022

## Context

ADR-022 deferred P2-2. The 0.1 core defines four capability operations
(`FILE_READ`, `HASH_COMPUTE`, `MEMORY_ALLOC`, `OUTPUT_EMIT`) in
`MVP_OPERATIONS`. The effect bits for `FS_WRITE`, `NET_CONNECT`,
`CLOCK_READ` and `CRYPTO_SIGN` already exist in the module format, but the
verifier rejects those operations and no reference host implements them.
A product pilot needs controlled versions of these operations without
changing the module format, ABI, verifier architecture or the rule that a
module never grants itself authority.

## Decision

Introduce `lbm-capability-broker` and the `lbm-broker` operator CLI.

* The vocabulary is extended through `is_supported_operation` (MVP four
  plus brokered four). `is_mvp_operation` remains unchanged for existing
  callers and tests. Unknown operations — including `NETWORK`,
  `PROCESS_SPAWN`, `NET_SEND`, `RANDOM_READ` and state mutation — remain
  unrepresentable and are rejected by the verifier and SCP.
* Each new operation maps to the effect bit that already exists in 0.1:
  `FILE_WRITE → FS_WRITE`, `NET_CONNECT → NET_CONNECT`,
  `CLOCK_READ → CLOCK_READ`, `CRYPTO_SIGN → CRYPTO_SIGN`. A module still
  needs a host policy grant that covers its declared grant; the verifier
  remains authoritative.
* `BrokerHost` implements `CapabilityHost` and `invoke_within`. File writes
  are relative-path only, restricted to explicit allowlist rules, never
  overwrite an existing file, and are fsynced. Network connections require
  an exact `host:port` or `host:*` allowlist rule, are limited by a
  connect/read timeout (also capped by the interpreter's host-call budget)
  and have a byte cap. `CLOCK_READ` returns Unix milliseconds from a fixed
  logical clock when configured, otherwise from the system clock.
  `CRYPTO_SIGN` signs the request bytes with an Ed25519 key supplied by the
  host configuration; no key material enters the audit log.
* Every invocation appends a JSONL audit event with a domain-separated
  digest of the request, the operation, resource, outcome and reason code.
  Denied calls are audited too.
* `FILE_WRITE` and `CRYPTO_SIGN` are denied when the corresponding
  configuration (allowlist or signing key) is absent. The broker is linked
  into the host process; it is not a remote capability service.

## Consequences

Positive: modules can ask for four additional real-world effects under
explicit host control; no module format, ABI, opcode or signature format
change; no new third-party dependencies; all calls are auditable and
quota-limited.

Negative: `CLOCK_READ` with the system clock is non-deterministic by nature
(and must be declared as an effect); network DNS resolution may block
inside `to_socket_addrs` before the connect timeout applies, so hosts that
need hard deadlines should use IP literals or an out-of-process proxy;
`FILE_WRITE` is create-only, so update workflows need a new file name or a
future ADR. The broker does not sandbox the host process itself: OS-level
confinement remains the operator's responsibility.
