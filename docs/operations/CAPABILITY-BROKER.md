# Capability broker operations

`lbm-capability-broker` adds four opt-in host operations to the 0.1
capability vocabulary: `FILE_WRITE`, `NET_CONNECT`, `CLOCK_READ` and
`CRYPTO_SIGN` (ADR-025). The module format, ABI and verifier authority are
unchanged: a module still needs a host policy grant covering its declared
grant, and execution still requires a `VerifiedModule`.

## Configuration

```json
{
  "root": "/srv/lbm-data",
  "allow_write": ["out/*", "reports/summary.txt"],
  "network_allowlist": ["example.com:443", "127.0.0.1:8080"],
  "max_read_bytes": 1048576,
  "max_write_bytes": 65536,
  "max_network_bytes": 65536,
  "max_sign_bytes": 65536,
  "connect_timeout_ms": 2000,
  "signing_seed_hex": "<64 hex characters; omit to deny CRYPTO_SIGN>",
  "signer_id": "broker-1",
  "logical_now": 0,
  "revoked": ["rev-bad"],
  "audit_path": "/var/log/lbm-broker.jsonl"
}
```

All file resources are relative to `root`; absolute paths, `..` and symlinks
that escape `root` are refused. File access is not check-then-use: `FILE_READ`
opens the file first, then requires the canonical path to stay under `root`
and (on Unix) compares the handle's `(device, inode)` with that path, rejecting
a handle that changed between resolution and open; the read is capped at
`max_read_bytes` on the handle itself. `FILE_WRITE` runs the same post-create
verification before writing bytes. On non-Unix platforms `std` exposes no
comparable file identity, so only the canonical-containment check applies
there (residual limitation, ADR-032). `allow_write` accepts exact relative
paths or `prefix/*` rules. `FILE_WRITE` creates new files only (never
overwrites) and fsyncs them. `NET_CONNECT` accepts exact `host:port` or
`host:*` allowlist rules, applies connect/read timeouts capped by the
interpreter's host-call budget, and caps response bytes. `CLOCK_READ` returns
Unix milliseconds from `logical_now` when set, otherwise from the system
clock; it is a non-deterministic effect by nature. `CRYPTO_SIGN` signs the
request payload with Ed25519 using the configured seed; key material is never
written to the audit log.

Use `lbm-broker check <config.json>` to validate a configuration without
secrets in the output, and `lbm-broker audit <config.json> [N]` to print the
last N audit entries.

## Host integration

```rust,ignore
use lbm_capability_broker::{BrokerHost, BrokerPolicy};

let policy = BrokerPolicy::load("/etc/lbm/broker.json")?;
let mut host = BrokerHost::new(policy);
let outcome = runtime.run(&verified, &mut host)?;
```

Denied calls are recorded too: each audit entry carries a monotonic sequence,
a timestamp, the operation, resource, `ok` or `denied`, a stable reason code
and a domain-separated digest of the request. `grant_state` lifecycle guards
(expiry and revocation) still apply before any call reaches the broker.

## Limits

The broker is linked into the host process; it is not a remote capability
service and does not sandbox the host process itself. OS-level confinement
is the operator's responsibility. DNS resolution may block before the
connect timeout applies, so prefer IP literals when hard deadlines matter.
`FILE_WRITE` is create-only; update workflows need a new file name or a
future ADR. Unknown operations such as `PROCESS_SPAWN`, `NET_SEND`,
`RANDOM_READ` and state mutation remain rejected by the verifier.
