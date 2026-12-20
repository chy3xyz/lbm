# Forward-compatibility analysis (P2-6 tooling)

P2-6 asks for optional-tag skipping, feature negotiation and migration tooling
for future minor versions. The 0.1 format rejects unknown tags by design and
its layout is frozen ([ADR-022](../decisions/ADR-022-p2-deferred.md)), so
`lbm-compat` is an **opt-in, read-only analysis layer**, not a format change
([ADR-027](../decisions/ADR-027-compat-tooling.md)). It runs the same framing
rules the container uses, but reports rather than enforces the version gate.

## What it does

* **inspect** — decodes the 64-byte header, section table and top-level TLVs,
  validating bounds, reserved fields, section hashes and TLV framing; classifies
  each section and top-level TLV as known/unknown against the canonical codec's
  tag sets.
* **negotiate** — returns `compatible`, `skippable` or `incompatible`:
  * `reject` policy (default) fails closed on any unknown section or TLV;
  * `skip_optional` policy marks unknowns non-blocking **only** when their
    critical flag (`TLV_FLAG_CRITICAL`, bit 0) is clear.
  * version, ABI or schema-hash mismatch, header flags, missing required
    sections and any critical unknown are always `incompatible`.
* **migration check** — reports whether a module could be projected to a
  0.1-clean form without a format revision (`migratable`).

Nested TLVs are intentionally opaque — classifying them would duplicate the
canonical codec and risk drift.

## Running it

```sh
# Full deterministic campaign: five committed fixtures + four synthetic cases
cargo run -p lbm-compat -- --root . --full --out tests/compat

# Inspect specific modules
cargo run -p lbm-compat -- --root . tests/fixtures/arithmetic.lbm

# Advisory skip-optional policy
cargo run -p lbm-compat -- --root . --policy skip_optional --fixtures

# Machine-readable report
cargo run -p lbm-compat -- --root . --full --json
```

The committed `tests/compat/report.json` records 6 `compatible`, 2 `skippable`
and 1 `incompatible` outcome across 9 inspections. Five suite tests assert the
report matches a fresh run, that critical unknowns are always fail-closed, that
`reject` rejects optional unknowns while accepting clean modules, that a
skippable unknown section is migratable, and that framing corruption is
rejected.

## Honest boundaries

* This is **tooling, not a format revision**. It does not change the binary
  layout, make unknown tags executable, or rewrite module bytes. The normal
  `lbm` path still rejects unknown tags.
* `skip_optional` is advisory: it describes what a future reader *could* do,
  not what the current 0.1 reader will do.
* P2-6 stays **Deferred** in the roadmap. Closing it still requires a module
  format revision with its own ADR covering parser-side optional-tag skipping,
  a wire format for feature negotiation and byte-rewriting migration (with
  re-verification and re-signing).

See [ADR-027](../decisions/ADR-027-compat-tooling.md),
[BINARY-0.1.md](../specification/BINARY-0.1.md) and
[ROADMAP-production.md](../ROADMAP-production.md).
