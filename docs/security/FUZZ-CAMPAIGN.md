# 72-hour fuzz campaign runbook (ADR-023)

Status: **tooling ready, gate not run**. The scripts in this document make the
ADR-023 release gate reproducible; they do not perform the campaign or close
the waiver. Until a dated addendum references a clean run, the 72-hour gate
remains unmet and the pilot waiver stands.

## 1. What the gate requires

ADR-023 and `docs/ROADMAP-production.md` exit criterion 3 require:

1. All eleven coverage-guided targets run for **72 hours each**: the five frozen
   0.1 TCB targets (`parser`, `verifier`, `runtime`, `capsule`, `registry`) and
   the six KnotLang / LBM 0.2 Stage A targets required by ADR-034 D9
   (`knot_parse`, `knot_ksir_decode`, `knot_compile_pipeline`,
   `lbm_sc_decode`, `lbm_sc_verify`, `lbm_sc_run`).
2. A pinned nightly toolchain, the exact commit, per-target execution counts,
   corpus state and zero findings recorded as release evidence.
3. Zero crashes, zero sanitizer diagnostics and zero crash artifacts; any
   artifact is triaged and fixed with a regression test before the gate can
   restart.
4. `cargo audit`, `cargo deny check` and SBOM validation clean (CI `security`
   job already enforces these).

A twelfth cargo-fuzz target, `capval_codec`, covers the non-normative 0.2
prototype byte boundary via `lbm_capval::fuzz::check_input`. It runs in the
`./scripts/fuzz-targets.sh` smoke suite but is **excluded** from the ADR-023
72-hour TCB gate and from `scripts/fuzz-campaign.sh`; prototype findings do not
promote or block the 0.1/0.2 production evidence.

The campaign is sequential by default (about 30 days of wall-clock time on one
runner). With `--parallel` and one core per target it completes in about 72
hours wall-clock; the gate still requires 72 hours **per target**, not 72 hours
shared across eleven targets.

## 2. Prerequisites

```sh
rustup toolchain install nightly
cargo install cargo-fuzz --locked
cargo +nightly fuzz --version
```

Use a stable runner with at least 10 free cores for `--parallel`, enough disk
for the growing corpora (the script copies, never edits, the committed
`fuzz/corpus/`), and no other heavy jobs. Pin the nightly date rather than
tracking a moving `nightly` when reproducibility matters:
`LBM_FUZZ_TOOLCHAIN=nightly-2026-12-20`.

## 3. Validate, smoke-test, then run

```sh
# 1. Validate configuration without touching a runner.
./scripts/fuzz-campaign.sh --dry-run

# 2. Smoke test the full pipeline (gate report is expected to FAIL).
./scripts/fuzz-campaign.sh --seconds 60 --targets parser \
  --out target/fuzz-campaign/smoke

# 3. Gate-eligible run. Keep the console log with the evidence.
set -o pipefail
./scripts/fuzz-campaign.sh --parallel \
  --out "target/fuzz-campaign/72h-$(date -u +%Y%m%dT%H%M%SZ)" \
  2>&1 | tee campaign.console.log
```

A smoke run writes a report whose `gate.pass` is `false` because the duration
and target coverage are below the gate; that is expected and is not evidence
of a finding.

## 4. Configuration

| Option / environment | Meaning |
|----------------------|---------|
| `--hours HOURS` / `LBM_FUZZ_CAMPAIGN_HOURS` | Hours per target; default `72` |
| `--seconds SECONDS` / `LBM_FUZZ_CAMPAIGN_SECONDS` | Seconds per target; overrides `--hours` for smoke tests |
| `--parallel` | Run targets concurrently; default sequential |
| `--targets CSV` / `LBM_FUZZ_TARGETS` | Subset of the eleven targets; a subset never passes the gate |
| `--out DIR` / `LBM_FUZZ_CAMPAIGN_DIR` | Run directory; default `target/fuzz-campaign/<UTC timestamp>` |
| `--corpus DIR` / `LBM_FUZZ_EXTRA_CORPUS` | Extra binary seeds: `DIR/<target>/*.bin` or `DIR/*.bin` |
| `--dry-run` | Print the resolved plan and exit |
| `LBM_FUZZ_TOOLCHAIN` | Rust toolchain, default `nightly` |
| `LBM_FUZZ_LIBFUZZER_ARGS` | Extra libFuzzer flags, e.g. `-rss_limit_mb=8192` |

Each target starts from a fresh scratch corpus seeded with the committed
`fuzz/corpus/<target>/seed-*.bin` files. Newly discovered inputs and crash
artifacts stay under `--out`; the committed corpora are never modified. The
script refuses `--out` inside `fuzz/corpus/`.

## 5. Outputs

```text
<run-dir>/
├── toolchain.txt                 # UTC time, commit, requested toolchain, rustc/cargo/cargo-fuzz versions
├── manifest.tsv                  # per-target status, duration, exit code, artifact and corpus counts
├── report.json                   # lbm-fuzz-campaign/1 evidence schema
├── report.md                     # human-readable summary
├── campaign.console.log          # if you used tee
└── <target>/
    ├── corpus/                   # committed seeds + evolving libFuzzer inputs
    ├── artifacts/                # crash/timeout/OOM artifacts; must be empty for a clean gate
    ├── logs/libfuzzer.log        # raw libFuzzer stdout/stderr with final stats
    ├── meta.tsv                  # one row folded into manifest.tsv
    └── status.txt                # pass or fail
```

`report.json` records `gate.pass = true` only when all eleven required targets
(plus any extra recorded targets) are present, every target is clean, requested duration is at least 259,200 s
and actual duration is at least 259,200 s minus a 60 s scheduling tolerance.
The tolerance covers runner scheduling jitter, not a shortened campaign; do not
round a 71-hour run up.

## 6. Triage a finding

1. **Preserve first.** Keep the whole run directory. The artifact path is in
   `report.md` and `manifest.tsv`; do not rerun over it.
2. **Reproduce.** Feed the artifact as a single input:
   `cargo +nightly fuzz run <target> -- <artifact>`. Record the exact toolchain
   and commit from `toolchain.txt`.
3. **Minimize and classify.** Capture the panic/assertion, the violated
   invariant from `FUZZ-0.1.md` §4, and a severity using the rubric in
   `SECURITY-REVIEW-CHECKLIST.md`.
4. **Fix with a regression test.** Add the minimized input to the appropriate
   test or committed corpus only after the fix; add the reproducer command to
   the test comment.
5. **Restart the gate.** Any crash re-opens the gate. Run a fresh 72-hour
   campaign per target on the fixed commit; incremental resume does not close
   ADR-023.
6. **Disclose if needed.** A security-relevant finding follows `SECURITY.md`;
   do not claim the campaign is clean in release notes.

## 7. Closing the gate

After a clean run, add a dated addendum to
`docs/decisions/ADR-023-fuzz-campaign-gate-waiver.md`:

```markdown
## Addendum YYYY-MM-DD — 72-hour campaign closed

- Commit: <git sha>
- Toolchain: <rustc / cargo / cargo-fuzz versions from toolchain.txt>
- Duration: 259,200 s per target (start UTC → end UTC)
- Targets and executions: <from report.md>
- Corpora: <run-dir>/<target>/corpus, final counts <from report.md>
- Findings: zero crashes / zero artifacts / zero sanitizer diagnostics
  (or links to regressions for previously triaged findings)
- Evidence: <retained run directory or immutable artifact link>
- Status: ADR-023 gate PASS; criterion 3 no longer waived for this release.
```

Only then update `docs/ROADMAP-production.md`, `README.md` and `CHANGELOG.md`
to say the 72-hour campaign is clean. Keep the graded claims in
`docs/guide/performance-productivity.md` until Stage 3 SLOs are also met.

## 8. Limits

This campaign is evidence of panic-freedom and invariant stability over the
inputs explored, not a proof of absence of bugs. Real-world agent plans are
introduced in Stage 1 of `docs/guide/production-validation.md`; sanitize them
before using them as extra seeds, and feed sanitized rejection samples back
into the corpus there. Fuzzing does not replace the independent review in
`SECURITY-REVIEW-CHECKLIST.md`.
