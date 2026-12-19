# Contributing

Thanks for your interest in LBM — contributions of **code, docs, tests, issue
reports and examples** are all welcome. This is a reference implementation with
a strong safety story, so a few rules keep changes safe and reviewable. Please
read them once; after that they become second nature.

## Ways to contribute

| What | Good first step |
|------|-----------------|
| 🐛 **Report a bug** | Open an issue with the version (`lbm --version`), the exact command, expected vs. actual result, and the `lbm-cli/1` JSON if you used `--json`. |
| 📖 **Improve docs** | Fix a stale command, clarify a guide, or translate a page. Docs-only PRs are the easiest way to start. |
| 🧪 **Add a test** | Every verifier change needs an accept *and* a reject case; every bug fix needs a test that fails before the fix. |
| 🔧 **Implement a feature** | Check [the roadmap](docs/ROADMAP-production.md) and open an issue first for anything that touches the verifier, runtime or capability model. |
| 💬 **Ask / discuss** | Open a GitHub Issue for questions and design ideas — `Docs`/`question` labels are fine. |

**Looking for a place to start?** Good first contributions are: an example plan
in `examples/plans/`, a new use case in
[`docs/guide/use-cases.md`](docs/guide/use-cases.md), or a missing diagnostic
explanation in `docs/specification/DIAGNOSTICS-0.1.md`. They exercise the same
build/verify/test loop without touching the trusted computing base.

## Before you open a PR

1. Open or claim an issue so work is not duplicated.
2. Keep the change focused; one idea per PR makes review fast.
3. Run the checks below — CI runs the same gates on three OSes and two
   toolchains, so a green local run saves a round trip.
4. Describe **what changed, why, and which tests prove it**. Do not claim
   guarantees that are not covered by a test.

## Ground rules

1. **IR never depends on binary.** `lbm-ir` must not import `lbm-binary`,
   `lbm-parser`, `lbm-canonical` or `lbm-encoder`.
2. **Verifier never depends on generator.** `lbm-verifier` must not import
   `lbm-generator`; `lbm-generator` must not import `lbm-verifier`.
3. **Runtime never trusts modules.** Only a `VerifiedModule` is executable; do
   not add public constructors for it outside `lbm-verifier`, and keep the
   pre-execution integrity re-hash in `lbm-runtime`.
4. **AI has no authority.** Do not add opcodes or capability operations that
   bypass `CapabilityHost` or the host policy.
5. No crate cycles. `cargo check --workspace` is the check.
6. `#![forbid(unsafe_code)]` stays on every crate.
7. JSON is for debug output, tests and SDK interaction only — never the internal
   representation.
8. **Descriptive layers never mint authority.** `lbm-proof`, `lbm-scp`,
   `lbm-registry`, `lbm-wasm` and `lbm-fuzz` must not add dependencies to
   `lbm-verifier`, `lbm-ir` or `lbm-interpreter`, must not create a
   `VerifiedModule` (only `lbm-verifier` can), and must never let proof
   records, stored verification records, capsule signatures/requests/evidence
   or WASM output replace a fresh `verify(...)` call. SCP and registry must
   re-parse/re-verify bytes under the caller's own `VerifyPolicy`.
9. `lbm-wasm` accepts only `VerifiedModule` and the closed numeric fragment;
   widening it to capabilities, byte values or hashing requires a new ADR and
   a differential test against the interpreter.

## Changing the opcode registry

Opcode ids, names, signatures, effects, determinism and cost models live in
`crates/lbm-opcode/src/lib.rs` and are documented in
`docs/specification/OPCODE-0.1.md`. Adding an opcode requires updating:

* the registry entry (id must preserve sort order and uniqueness),
* actual-effect computation in `lbm-effects` if the effect is dynamic,
* fuel estimation in `lbm-resource` if the cost is linear,
* interpreter semantics in `lbm-interpreter`,
* tests in `tests/suite/tests/verifier.rs` and `runtime.rs`,
* the spec and, for any deliberate deviation, a new ADR.

## Changing the binary layout

`docs/specification/BINARY-0.1.md` is the source of truth for offsets, field
widths and TLV tags. Any layout change breaks pinned fixture hashes; regenerate
the fixtures with the CLI and update the pins in `tests/suite/tests/common/mod.rs`
and the README table.

## Tests

Before sending a change:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit                 # advisories (RustSec)
cargo deny check            # advisories, licenses, bans, sources (deny.toml)
python3 scripts/sbom.py --check > /dev/null
./scripts/fuzz-targets.sh 10  # optional: cargo-fuzz targets, nightly + cargo-fuzz
```

CI runs `scripts/check.sh` on Linux, macOS and Windows for both stable and
MSRV 1.85.0; keep new code compatible with 1.85.

* Add a focused test for every bug fix — preferably an integration test that
  fails without the fix.
* Verifier changes need both an accept and a reject case, and should assert on
  the diagnostic code (`DiagCode`) rather than just `is_err()`.
* Runtime changes need a test that the limit or capability is actually enforced.
* Capability lifecycle changes must keep the pre-invoke check in
  `lbm-interpreter` (expiry and revocation refuse the call before quota is
  charged or the host is invoked) and cover `grant_state` unit tests in
  `lbm-capability` plus `tests/suite/tests/runtime.rs` and
  `crates/lbm-cli/tests/cli.rs`.
* Keep mutation smoke tests deterministic (`fuzz_smoke.rs` uses a fixed-seed
  xorshift PRNG, no time or thread randomness).
* New untrusted-byte entry points must be added to `lbm-fuzz` (`check_*`
  boundaries and `seed_corpus`): panic-freedom, canonicalization idempotence,
  encoder/decoder agreement and container round-trips are asserted per input.
  Run `cargo test -p lbm-fuzz` and a campaign
  (`cargo run -p lbm-fuzz -- --iterations 20000`); `scripts/check.sh` runs
  20k inputs and CI runs a dedicated 100k-input job. If the boundary gets its
  own cargo-fuzz target, add a `fuzz_*` entry point in `lbm-fuzz`, a wrapper in
  `fuzz/fuzz_targets/`, regenerate corpora with
  `cargo run -p lbm-fuzz -- --write-corpus fuzz/corpus` and add the target to
  `FUZZ_TARGETS` and `scripts/fuzz-targets.sh`.
* Dependency changes: run `cargo audit` and `cargo deny check` (no new
  advisory ignores without a reasoned entry in `deny.toml`); keep `sha2 0.11`
  pinned at `0.11.0` in `Cargo.lock` for MSRV 1.85 unless the MSRV is raised.
  Regenerate the SBOM check with `python3 scripts/sbom.py --check`.
* WASM backend changes need a structural check (`assert_wellformed` in
  `tests/suite/tests/wasm.rs`) and a differential case against
  `lbm-interpreter`; the Node.js execution part is skipped automatically when
  `node` is absent, and trap codes are compared through the exported `trap`
  global.
* Bounded-loop changes touch the opcode registry, verifier CFG checks,
  interpreter header-entry counting, static resource multiplier and the WASM
  counter local; keep `tests/suite/tests/loops.rs` and the WASM differential
  cases green.
* The example plans in `examples/plans/` are part of the test surface
  (`include_str!` in `tests/suite` and `crates/lbm-cli/tests`). Keep them in
  sync with `docs/guide/authoring-programs.md`; CLI output formats and exit
  codes are asserted by `crates/lbm-cli/tests/cli.rs`.

## Documentation

* Specification edits go in `docs/specification/` (including `PROOF-0.1.md`,
  `SCP-0.1.md`, `REGISTRY-0.1.md`, `WASM-0.1.md`, `FUZZ-0.1.md` for the
  post-0.1 subsystems).
* Architecture and trust arguments go in `docs/architecture/`.
* Any decision that deviates from or interprets the draft goes in an ADR under
  `docs/decisions/` (context, decision, consequences, alternatives, deviations).
* Public API compatibility promises, the specification-revision vs module
  format distinction and changelog rules live in `docs/SEMVER.md`. Every crate
  keeps `#![forbid(unsafe_code)]`; every library crate keeps
  `#![deny(missing_docs)]`, so new public items need doc comments.
* User-visible changes add an entry under `## [Unreleased]` in `CHANGELOG.md`
  (Keep a Changelog categories; use `Format` for wire/on-disk changes and name
  old/new versions and legacy decoding behaviour).
* Run `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` before
  hand-off; CI runs the same command in the `docs` job.
* Do not claim guarantees that are not covered by a test.
