# ADR-024: single-node authenticated registry service

Status: Accepted (2026-12-18) · Supersedes the service portion of ADR-022

## Context

ADR-022 deferred P2-1 (registry as a service). The local `lbm-registry`
crate already provides content addressing, crash-safe writes, object
integrity checks, revocation and re-verification on instantiation, but a
team needs a network-accessible registry with authentication, tenant
isolation, quotas and an operator-visible audit trail before the 0.1
workspace can be used by more than one person.

## Decision

Add `lbm-registry-service` and the `lbm-registry-server` binary: an HTTP/1.1
service built only on `std` plus dependencies already in the workspace.

* **Authentication** uses bearer tokens. The config stores only the
  hex-encoded SHA-256 of each token; comparison is length-checked and
  constant-time over the digest bytes. There is no built-in user database.
* **Authorization** has three roles: `read`, `write`, `admin`. Writing
  (register, instantiate, revoke) requires `write`; retention/GC requires
  `admin`. Tenant ids are restricted to ASCII alphanumeric, `-` and `_`
  and map to one directory under `data_dir/tenants/<id>`.
* **Quotas** are per tenant: maximum module entries and maximum canonical
  module bytes. Oversized bodies return HTTP 413 and quota exhaustion
  returns 429. Verification records are capped by the retention setting and
  pruned after each mutation.
* **Audit** is an append-only JSONL file (`data_dir/audit.jsonl`) with
  timestamp, method, path and status for every request; the registry's own
  self-checking `VerificationRecord`s remain the authoritative verification
  history.
* **Integrity and concurrency** are inherited from `lbm-registry`: every
  request loads the tenant image from disk, `load_from_dir` re-checks every
  object, and mutations are serialized in-process and protected by the
  advisory writer lock on disk. A corrupt image or object fails closed with
  HTTP 500 instead of serving cached data.
* **Trust boundary** is unchanged: every register and instantiate request
  is re-verified under the caller's policy. A stored accepted record never
  grants authority.

Explicitly out of scope: TLS termination (deploy behind a reverse proxy),
replication, multi-node failover, token issuance/rotation UI, gRPC, and
cross-tenant sharing. These need an additional ADR and a threat model for
network exposure.

## Consequences

Positive: a single binary can be deployed for a controlled team pilot with
auditable access and no new third-party dependencies; module format and ABI
are unchanged.

Negative: the service is a single point of failure; operators must provide
TLS, backups and process supervision. HTTP requests are handled on threads
with a 5-second I/O timeout and a 16 MiB body cap; there is no per-tenant
rate limiting beyond quotas. The registry lock file must be cleared by an
operator after a crashed writer, as documented for the local registry.
