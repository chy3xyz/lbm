# Semantic Module Registry 0.1

Status: implemented by `lbm-registry` (tests in `tests/suite/tests/registry.rs`).

The registry is a content-addressed store of canonical modules plus an append
audit log of verification runs. It is a **store and audit trail**, not an
authority: stored records never replace verification.

## 1. Model

* A module is stored by `ModuleHash` of its canonical bytes. The same bytes
  registered again is idempotent (`Registration::newly_registered == false`)
  and appends a fresh `VerificationRecord`.
* Logical identity `(module_id, version)` is pinned to exactly one hash for
  the lifetime of the registry; a different hash claiming the same identity is
  `VersionConflict`. Names are unique among all entries (including revoked
  ones) → `NameConflict`.
* `register` / `register_bytes` validate the name, re-parse and
  re-canonicalize the bytes (non-canonical bytes → `InvalidModule`), then run
  `verify(canonical, policy)`.
  * Success: the entry is stored (name, module_id, version, intent_id,
    declared effects, canonical bytes) and an accepted `VerificationRecord` is
    appended.
  * Failure: nothing is stored; a rejected record is appended and
    `VerificationFailed { module_hash, diagnostics }` is returned.
* `revoke(hash, reason)` requires a non-empty reason (≤ 1024 bytes). The entry
  stays visible via `get` / `entries` for audit, disappears from all lookup
  queries (`find_by_name`, `find_version`, `find_by_intent`,
  `entries_with_effects`) and cannot be instantiated (`Revoked`). Revoking an
  already-revoked module is `AlreadyRevoked`; an unknown hash is
  `UnknownModule`.

## 2. Instantiation

`instantiate(hash, policy)`:

1. Requires an existing, non-revoked entry.
2. Runs `verify(entry.canonical(), policy)` from scratch under the **caller's**
   `VerifyPolicy`, ignoring every stored record (even an accepted record under
   the very same policy hash).
3. Appends a `RecordPurpose::Instantiation` record (accepted or rejected).
4. Returns the resulting `VerifiedModule` token bound to the caller's policy,
   or `VerificationFailed`.

## 3. Verification records

```rust
pub struct VerificationRecord {
    pub sequence: u64,
    pub module_hash: Hash256,
    pub policy_hash: Hash256,
    pub verifier_version: String,
    pub purpose: RecordPurpose,   // Registration = 1, Instantiation = 2
    pub accepted: bool,
    pub diagnostic_count: u32,
    pub digest: Hash256,
}
```

`digest = SHA-256("LBM-REGISTRY-RECORD-V0.1|seq|module_hash|policy_hash|verifier_version|purpose|accepted|diagnostic_count")`.
`digest_valid()` recomputes it. Digests detect accidental corruption; they are
not signatures.

## 4. Persistence

`save_to_dir(dir)` writes:

* `dir/objects/<module_hash>.lbm` — one canonical byte copy per stored module
  (revoked entries included, for audit), written **before** the index,
* `dir/registry.lbmreg` — the self-contained deterministic image below; its
  rename is the commit point.

`load_from_dir(dir)` reads and fully validates `registry.lbmreg`, then reads
every referenced object file and compares it byte-for-byte with the module
bytes embedded in the index. A missing or altered object is
`CorruptObject { module_hash, reason }`; unreferenced object files and
leftover temp files are ignored.

### Crash safety and concurrency (`ADR-009`)

* **Atomic replacement.** Each file is written to `<name>.tmp` in the same
  directory, `fsync`ed, renamed over the destination, and the parent directory
  is `fsync`ed on Unix. After a crash the directory holds either the previous
  complete registry or the new one. Objects are content-addressed and
  immutable, so unchanged objects are not rewritten.
* **Stale temp files.** A crashed writer may leave `registry.lbmreg.tmp` or
  `<64 hex>.lbm.tmp`. Load ignores them; the next successful save (under the
  writer lock) removes them.
* **Writer lock.** `RegistryLock::acquire(dir)` creates `dir/registry.lock`
  with `create_new` (atomic fail-closed lock; contents `pid=<pid>` and
  `version=<n>`). A second acquirer gets `Locked { path }`. Dropping the guard
  removes the lock file. `save_to_dir` takes the lock itself and releases it;
  `save_to_dir_locked(dir, &lock)` is for read-modify-write cycles that must
  stay exclusive across load and save (used by the CLI `registry add`,
  `instantiate` and `revoke` commands; `list` is lock-free). A lock file left
  by a crashed writer is not broken automatically: the operator confirms no
  writer is active and removes `registry.lock`.
* **Integrity.** Decode validates structure, content addresses and the audit
  log; load additionally validates the object files. Neither can repair a
  corrupt image — corruption is reported, never silently dropped.

### Format version and migration

The header carries the image format version (currently `1`). `decode` accepts
the current version, rejects a newer version with an explicit "newer than
supported" error, and routes any older version within
`OLDEST_SUPPORTED_VERSION..=REGISTRY_VERSION` through `migrate_image`, whose
result is re-validated as the current format. Version 1 is both current and
oldest, so `migrate_image` currently rejects every version; it is the single
hook a future format bump extends.

### Image format (little-endian)

```text
Header (32 bytes)
  0..8   magic "LBMREG01"
  8..10  version u16 = 1
  10..12 flags u16 = 0
  12..16 entry_count u32
  16..20 record_count u32
  20..24 reserved u32 = 0
  24..32 next_sequence u64

Entry   (strictly ascending module_hash)
  module_hash [32] | major u16 | minor u16 | patch u16 |
  declared_effects u64 | registered_sequence u64 | revoked u8 |
  name_len u16 | module_id_len u16 | intent_len u16 | reason_len u16 |
  bytes_len u32 | name utf8 | module_id utf8 | intent_id utf8 |
  revoke_reason utf8 | canonical module bytes

Record   (strictly increasing sequence)
  sequence u64 | module_hash [32] | policy_hash [32] |
  verifier_version_len u16 | purpose u8 | accepted u8 |
  diagnostic_count u32 | digest [32] | verifier_version utf8
```

Decode validates, in addition to bounds and magic: strictly ascending hashes,
record append order, record digests, that every stored module byte image is
canonical, that its hash matches the entry address, and that declared
`module_id`/version/intent/effects match the module bytes. Any mismatch is
`MalformedRegistry`; count/size overflows are `LimitExceeded`.

Limits: `MAX_ENTRIES = 1024`, `MAX_RECORDS = 16384`, `MAX_NAME_LEN = 256`,
`MAX_REVOKE_REASON_LEN = 1024`, `MAX_MODULE_BYTES = 8 MiB`,
`MAX_REGISTRY_BYTES = 64 MiB`.
