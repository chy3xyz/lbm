# Registry service operations

`lbm-registry-server` is a single-node HTTP facade over the crash-safe
`lbm-registry` store (ADR-024). It adds authentication, tenant isolation,
quotas and an audit log without changing the module format, the verifier or
the trust boundary.

## Configuration

```json
{
  "listen": "127.0.0.1:8080",
  "data_dir": "/var/lib/lbm-registry",
  "retention_records": 4096,
  "tenants": [
    {
      "id": "team-a",
      "token_sha256": "<64 hex characters: SHA-256 of the bearer token>",
      "role": "write",
      "max_modules": 128,
      "max_module_bytes": 8388608
    }
  ]
}
```

Generate `token_sha256` with, for example,
`printf '%s' "$TOKEN" | shasum -a 256 | cut -d' ' -f1`. The token itself is
never stored in the config. Roles are `read`, `write` and `admin`; `admin`
additionally permits `POST /v1/admin/gc`. Tenant ids may contain only ASCII
letters, digits, `-` and `_`, and map to `data_dir/tenants/<id>/`.

Start with `lbm-registry-server <config.json>`. Terminate TLS at a reverse
proxy; the service itself speaks plain HTTP and should bind to a trusted
interface by default.

## API

All responses use `{"schema":"lbm-registry-service/1","ok":bool,"data":...,"error":...}`.
Errors keep the HTTP status (`401`, `403`, `404`, `409`, `413`, `429`, `500`).

| Method | Path | Role | Purpose |
|---|---|---|---|
| `GET` | `/healthz` | public | Liveness probe |
| `GET` | `/v1/modules?name=...` | read | List modules (`name` filter optional) |
| `POST` | `/v1/modules` | write | Register `{name, module_hex, policy?}` |
| `GET` | `/v1/modules/{hash}` | read | Fetch canonical module bytes as hex |
| `POST` | `/v1/modules/{hash}/instantiate` | write | Re-verify under `{policy}` and return a token |
| `POST` | `/v1/modules/{hash}/revoke` | write | Store `{reason}` and hide the module |
| `GET` | `/v1/audit` | read | Read the service access log |
| `POST` | `/v1/admin/gc` | admin | Prune verification records to the retention limit |
| `GET` | `/v1/tenants/{id}/quota` | read (own tenant) or admin | Show configured quota and usage |

`policy` is optional on `register`/`instantiate` and defaults to the
verifier's deny-all `VerifyPolicy`. Its accepted shape is:

```json
{
  "allowed_effects": ["PURE", "FS_READ"],
  "max_fuel": 1000000,
  "max_memory": 1048576,
  "allowed_capabilities": [{
    "capability_id": "cap-read",
    "resource_id": "example.txt",
    "operation": "FILE_READ",
    "scope": "example-data",
    "quota": 1,
    "expiry": 0,
    "delegation_policy": 0,
    "revocation_id": ""
  }]
}
```

Every request is re-verified; a stored acceptance record never substitutes
for verification. Revoked modules remain on disk for audit but cannot be
found by lookup or instantiated.

## Quota, retention and audit

* `max_modules` limits stored entries per tenant; an identical re-registration
  of an already stored hash is idempotent and does not consume quota.
* `max_module_bytes` caps a single module; larger request bodies return 413.
* `retention_records` keeps only the newest verification records after each
  mutation; sequence numbers are never reused. `POST /v1/admin/gc` can prune
  on demand.
* `data_dir/audit.jsonl` is an append-only access log with timestamp, method,
  path and status. The registry's own `VerificationRecord`s remain the
  authoritative record of verification attempts.
* A lock left by a crashed writer must be removed by an operator after
  confirming no writer is active, as for the local registry. A corrupt or
  missing object fails closed with HTTP 500.

## Limits

This service is deliberately single-node: no TLS, replication, failover,
token issuance UI, gRPC or cross-tenant sharing. Provide those at the
deployment layer or with a future ADR. Requests have a 5-second I/O timeout
and a 16 MiB body cap; there is no per-token rate limit beyond quotas.
