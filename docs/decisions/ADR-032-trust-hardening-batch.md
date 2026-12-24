# ADR-032: 0.1.1 trust-hardening batch (evidence-driven waivers, annotation rules, broker open-then-verify, Windows soak RSS)

Status: accepted

## Context

A review of the code base after ADR-031 (commit `bbbc702`) found that the
production gate had just turned green locally while CI on that commit was red,
and that several hardening items were documented as one thing and coded as
another:

1. `lbm-live-trust::validate_report` used `report.sbom_present != !digest.is_empty()`,
   which trips `clippy::nonminimal_bool` on the 1.85.0 and Windows stable CI
   jobs. The local gate (`scripts/check.sh`) only ran the local toolchain's
   clippy (0.1.100 at the time), so the break was not reproducible locally.
   A second latent defect was found while re-running the gate:
   `cli_record_happy_path_writes_report_and_exits_zero` compared two reports
   that each carry their own `verified_at_unix`, so it fails whenever the two
   `record` invocations straddle a second boundary.
2. `lbm-release-gate` hard-coded `stage0-external-review` and
   `stage0-72h-fuzz` as `Waived` with no evidence reader. Completing the
   external review or the 72-hour fuzz campaign would still require a code
   change to the gate, and a malformed report placed at an expected path would
   be silently ignored.
3. `lbm-soak::sample_rss_bytes` returned `None` on Windows, so a Windows
   runner could never produce a report with `rss_available: true` and thus
   never a gate-eligible soak, even though `Fuzz`/`Check`/`Soak` all run on the
   Windows CI matrix.
4. `lbm-types::TypeDefinition` carries `semantic_tag`, `unit` and
   `invariants`, which are encoded into the canonical type table (and thus
   into the module hash), but the verifier never inspected them: arbitrary
   bytes were accepted, two different structural types could share one tag, and
   the spec called them "documentation in 0.1".
5. `lbm-capability-broker` checked `canonicalize(path)`/`starts_with(root)`
   *before* opening or creating a file. A symlink swapped between the check
   and the `File::open`/`create_new` could redirect a read or create outside
   the host root, and `FILE_READ` read the whole path without a hard byte cap
   on the handle.
6. `lbm-binary::TLV_FLAG_CRITICAL` was documented as "must reject if unknown",
   implying non-critical unknown tags may be skipped, while `BINARY-0.1.md`
   and the codec reject every unknown tag in 0.1.

## Decision

1. **CI and local gate.** Simplify the boolean expression in
   `lbm-live-trust`, fix the time-dependent test by normalising only the
   timestamp before comparing, and make `scripts/check.sh` also run
   `cargo +1.85.0 clippy --workspace --all-targets -- -D warnings` whenever
   the 1.85.0 toolchain is installed (the CI matrix is unchanged).
2. **Evidence-driven Stage 0 checks.** `stage0-external-review` and
   `stage0-72h-fuzz` become optional evidence checks like the Stage 1–3 ones:
   * `tests/fuzz-campaign/report.json` (`lbm-fuzz-campaign/1`, the file
     `scripts/fuzz_report.py` already writes) promotes `stage0-72h-fuzz` when
     the report covers all five targets and every target independently passes
     `status=pass`, `exit_code=0`, `clean=true`, `artifact_count=0`,
     `stats.number_of_crashes=0`, `requested_seconds >= 259200` and
     `actual_seconds + 60 >= 259200`, with a 40-hex `git_commit` and a
     non-blank `toolchain.rustc`. The report's own `gate.pass` is ignored.
   * `tests/security-review/report.json` (`lbm-security-review/1`) promotes
     `stage0-external-review` when it names a reviewer, declares
     `independent: true`, pins a 40-hex commit and an ISO `completed_at`, lists
     all 12 TCB crates from ADR-020 in `scope`, carries a 64-hex
     `report_sha256`, and records `findings_open == 0`,
     `all_findings_resolved == true`, `findings_fixed + findings_open ==
     findings_total`. The gate verifies completeness and internal consistency
     only; it cannot authenticate the reviewer.
   * An absent report keeps the existing `Waived` status with evidence `-`
     and the ADR-020/ADR-023 reference (so the committed gate snapshot and its
     digest do not change). A malformed report is `Fail` in every mode; a
     well-formed report below threshold is `Open`; a satisfying report is
     `Pass`. No report of either kind is committed.
   * `stage3-rollout` keeps its explicit `Open` status and has no producer yet.
3. **Windows soak RSS.** `sample_rss_bytes` uses
   `powershell -NoProfile -NonInteractive -Command "(Get-Process -Id <pid>).WorkingSet64"`
   on Windows, rejecting non-positive or non-integer output. Other platforms
   still return `None` and remain never gate eligible. No new dependency or
   `unsafe` is introduced.
4. **Type annotation shape rules (verifier).** New diagnostics
   `INVALID_SEMANTIC_ANNOTATION` and `SEMANTIC_TAG_CONFLICT`:
   `semantic_tag` is 1–64 bytes `[A-Za-z][A-Za-z0-9_.:-]*`; `unit` is 1–32
   printable ASCII characters without whitespace; each invariant is 1–128
   bytes of printable ASCII plus inner spaces with no leading/trailing
   whitespace; one `semantic_tag` may be shared by several type ids only if
   their `TypeKind`s are identical. The module format, canonical encoding and
   hashes do not change (the annotation bytes were already part of the type
   table); modules without annotations and all existing fixtures behave
   exactly as before. The rules are documented in `TYPE-0.1.md` §1.1 and the
   two codes in `DIAGNOSTICS-0.1.md`. They validate shape and consistency
   only — no invariant is parsed, proved or claimed true.
5. **Broker open-then-verify.** `FILE_READ` opens the candidate first, then
   canonicalises it, requires the canonical path to stay under the root, and
   on Unix compares the handle's `(dev, ino)` with the canonical path's
   metadata, rejecting `resource changed between resolution and open`. Reads
   are capped at `max_read_bytes + 1` bytes from the handle itself (a file
   that grows after the `metadata` check still cannot exceed the limit).
   `FILE_WRITE` keeps the allowlist, canonical parent check and
   `create_new`, then applies the same post-create canonical/identity check;
   bytes are written only after it passes. On non-Unix platforms std exposes
   no file identity, so only the canonical-containment check applies there;
   this residual gap is recorded for the independent review.
6. **TLV flag honesty.** The `TLV_FLAG_CRITICAL` documentation now states
   that 0.1 rejects every unknown tag regardless of the flag and that the bit
   is reserved for a future minor version; behaviour and the existing tests
   are unchanged.

## Consequences

* CI is green on the full matrix again; the local gate reproduces the MSRV
  clippy job when the toolchain is installed.
* Promoting either Stage 0 check no longer requires editing the gate; a
  malformed artifact at either path now blocks even a pilot verdict.
* `cargo test --workspace` reports 418 tests (from 408): +2 release-gate
  promotion suites, +5 verifier annotation tests, +2 broker unit tests and
  +1 governance test for this batch.
* The committed `tests/release-gate/report.json` and its digest are
  unchanged: absent Stage 0 reports keep the `Waived` checks with the same
  details.
* Windows runners can now produce RSS-bearing soak reports; the 7×24
  requirement still requires a real 604,800-second run.
* Broker path handling is no longer a check-then-use race on Unix; non-Unix
  keeps a narrower residual race and should be reviewed during the audit.
* Type annotations remain descriptive metadata. A module carrying
  `invariants` still does not prove them, and nothing here closes the
  Semantic Contract Layer question.

## Alternatives

* *Add a clock and waiver expiry dates.* Rejected for now: ADR-020/023
  define revisit triggers, not calendar expiries; a date would create
  time-dependent tests and fake precision.
* *Define `lbm-security-review/1` as a signed envelope and verify signatures
  in the gate.* Rejected: it duplicates trust-store/key-distribution choices
  that belong to the external-review process; the gate should stay a
  consistency checker over committed artifacts and say so.
* *Relax TLV decoding to skip non-critical unknown tags.* Rejected: that is a
  format revision with canonical-hash consequences, deferred to 0.2; 0.1
  stays strict.
* *Fix broker TOCTOU with `O_NOFOLLOW`/`openat2` or the `cap-std` crate.*
  Rejected in this batch: `forbid(unsafe_code)`, no new dependencies, and
  cross-platform std support differs; the handle/canonical identity check is
  portable where std allows and is documented where it is not.
