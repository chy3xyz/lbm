# ADR-009: Crash-safe registry persistence, writer lock and object integrity

* Status: accepted
* Date: 2026-12-18
* Scope: `lbm-registry`, `lbm-sdk`, `lbm-cli`
* Related: `docs/specification/REGISTRY-0.1.md`, `docs/ROADMAP-production.md` (P0-4)

## Context

`Registry::save_to_dir` wrote `registry.lbmreg` and every object with plain
`fs::write`, index first. A crash or power loss mid-write could truncate the
index or leave an object half-written; two concurrent writers could interleave
files and produce an index whose audit sequence or objects belonged to another
writer; `load_from_dir` only parsed the index and never checked the object
copies. Images also had no documented upgrade path beyond hard-rejecting any
version other than 1.

## Decision

1. **Atomic file replacement.** Every persisted file is written to a fixed
   `<name>.tmp` sibling, `sync_all`ed, renamed over the destination, and the
   parent directory is `fsync`ed on Unix (`sync_dir`; no portable directory
   handle exists in `std`, so it is a no-op elsewhere). Objects are written
   before the index, and unchanged objects are not rewritten. The index rename
   is the commit point: after a crash the directory holds the previous complete
   registry or the new one.
2. **Stale temp recovery.** `load_from_dir` ignores `*.tmp` files. The next
   `save_to_dir*` (holding the lock) removes only the names this module creates:
   `registry.lbmreg.tmp` and `<64 hex>.lbm.tmp`.
3. **Advisory writer lock.** `RegistryLock::acquire(dir)` creates
   `dir/registry.lock` with `create_new(true)` (atomic `O_EXCL` semantics),
   writes `pid` and format version, and removes the file on `Drop`. A second
   acquirer — in-process or another process — gets `RegistryError::Locked`.
   `save_to_dir` takes the lock itself; `save_to_dir_locked(dir, &lock)` lets a
   read-modify-write sequence stay exclusive across load and save. CLI
   `registry add|instantiate|revoke` now use the locked pair for the whole
   cycle. A lock left by a crashed writer is **not** broken automatically
   (pid liveness is not portable): the operator removes `registry.lock` after
   confirming no writer is active. `list` stays lock-free.
4. **Integrity re-check on load.** `load_from_dir` decodes the index as before
   and then reads every referenced `objects/<hash>.lbm` and compares it
   byte-for-byte with the module bytes embedded in the index. Missing or
   altered objects are `RegistryError::CorruptObject { module_hash, reason }`.
   Unreferenced object files (the normal residue of a crash between object
   write and index rename) are ignored.
5. **Format version and migration hook.** `decode` peeks the header version:
   equal to `REGISTRY_VERSION` (1) parses normally, lower versions within
   `OLDEST_SUPPORTED_VERSION..REGISTRY_VERSION` go through
   `migrate_image(from_version, image)` and the result is fully re-validated,
   higher versions are rejected as newer than supported. Version 1 is both
   current and oldest, so `migrate_image` currently always rejects; it is the
   single place a future bump adds its step. The on-disk header and wire
   layout are unchanged.

## Consequences

* Existing version-1 registries and the image bytes are unchanged; no new
  dependency and no `unsafe`.
* Load is stricter than before: a registry directory missing its object files
  no longer loads. This is intentional (fail closed) and the CLI surfaces it.
* After a crash an orphan lock rejects writers (exit 1) until removed — an
  operator action, documented in the error message and `REGISTRY-0.1.md`.
* Lock acquisition is cooperative: a writer that ignores the API can still
  corrupt the directory, but atomic replacement still prevents partial files.
