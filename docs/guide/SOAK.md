# Sustained soak harness (`lbm-soak`)

`lbm-soak` drives the real LBM 0.1 pipeline under sustained load and emits one
`lbm-soak-report/1` document. It is the Stage 2 soak instrument named in
[production-validation.md](production-validation.md) §2: watch RSS, latency
distribution, registry growth, cache behaviour and state drift over 7×24 hours
on one reference host.

> Boundary first: this is a **synthetic single-process workload**. It does not
> replace the scripted fault injection in [CHAOS-CAMPAIGN.md](../security/CHAOS-CAMPAIGN.md),
> does not exercise OS-level faults (process kill, disk full, permission
> changes, network partition), and does not sample real agent traffic. A report
> is gate eligible only when `measured_seconds >= 604800`; **7×24 means
> actually running for 604,800 seconds.** The committed
> `tests/soak/report.json` is an 8-second smoke run with `gate_eligible: false`
> and is **not** gate evidence.

## What the harness does

Every iteration rotates through three pure example modules
(`arithmetic`, `branch`, `division`) built by `ExampleGenerator`, canonicalized,
and verified under the default deny-by-default `VerifyPolicy` with fixed inputs
that do not trap:

1. **Independent verification** — one full `lbm_verifier::verify()` call per
   iteration; counted in `verifications` (so `verifications == iterations`,
   failures included).
2. **Cache-served verification** — one `VerificationCache::verify()` lookup per
   iteration against a cache sized for the workload. The first lookup per
   module is a miss (the real verifier runs); later lookups are hits. Counted
   in `cache_misses` / `cache_hits`, which sum to `iterations`. The fresh token
   and the cached token must name the same module hash.
3. **Execution** — the cached `VerifiedModule` runs through
   `lbm_runtime::Runtime` bound to the same policy with `DenyAllHost` and fixed
   inputs via `run_with_inputs`. A run must return normally (`Returned`), and
   the evidence must be bound to the verified module and policy hash. Counted
   in `executions`.
4. **Drift checks** — the first observation of each module sets a baseline; later
   observations must match it exactly:
   * `module_hash_stable` — canonical module hash unchanged;
   * `verdicts_stable` — verification verdict fingerprint (acceptance, checks
     performed, every check flag, diagnostics) unchanged;
   * `evidence_digest_stable` — `lbm_evidence::evidence_digest` over the
     execution evidence with the wall-clock `timestamp` zeroed (the live record
     stamps `unix_timestamp()`, which would otherwise change every second). The
     digest still binds module hash, policy hash, status, fuel consumed, peak
     memory, outputs digest and output/emission counts.
5. **Registry cycle** — every 4,096 iterations the harness registers one
   rotating example (`soak-arithmetic`, `soak-branch`, `soak-division`) into a
   `lbm_registry::Registry`, prunes verification records to the newest 64 and
   saves the registry to a temporary directory. After the loop it always does
   one final register/save if iterations are pending, then reopens the registry
   with `Registry::load_from_dir` (index decode, self-checking records, object
   bytes compared against the index), checks it equals the in-memory registry
   and records `registry_objects` (module entries), `registry_bytes` (all files
   under the temporary directory) and `registry_reload_ok`. The temporary
   directory is removed afterwards.
6. **RSS sampling** — at start, every `--sample-ms` and at the end. A sampling
   failure at start or mid-run never aborts the soak: `rss_available` becomes
   `false`, the RSS fields are zeroed and (for a mid-run failure) a failure is
   recorded.
7. **Latency** — each iteration times verification + cache lookup + execution
   and keeps microseconds. The buffer holds `MAX_LATENCY_SAMPLES` (262,144)
   samples and is allocated before the start RSS reading. When full it is
   deterministically halved (every second retained sample kept, acceptance
   stride doubled), so memory stays bounded and each retained sample keeps
   representing a comparable number of iterations; `latency_max_us` is tracked
   separately over every iteration. Percentiles use nearest-rank over the
   retained samples sorted ascending.

Unexpected verification, execution, registry, RSS-sampling or drift problems
are appended to `failures` (at most 64 entries plus one summary line; the run
never aborts) and reflected in `gate_eligible`.

## Run it

```sh
# Smoke run (about 8 s) with the launcher script:
./scripts/soak.sh --seconds 8 --sample-ms 500 --out tests/soak

# Or directly:
cargo run -q -p lbm-soak -- run --seconds 8 --sample-ms 500 --out tests/soak --json

# Validate any saved report (schema, invariants, recomputed gate_eligible):
cargo run -q -p lbm-soak -- check --report tests/soak/report.json
```

`./scripts/soak.sh --dry-run --hours 168` prints the plan and whether the
requested duration can be gate eligible, without running anything.

Typical short-run summary:

```text
soak report: schema=lbm-soak-report/1 target_seconds=8 measured_seconds=8 required_seconds=604800
  iterations=66138 verifications=66138 executions=66138 cache_hits=66135 cache_misses=3
  registry: objects=3 bytes=8203 reload_ok=true
  rss: available=true start=1.5MiB end=3.0MiB peak=3.0MiB growth=1556480 bytes limit=33554432 bytes
  latency_us: p50=102 p99=143 max=12168
  drift: module_hash_stable=true verdicts_stable=true evidence_digest_stable=true
  failures: none
  gate_eligible: false
    not eligible: measured_seconds 8 is below the required 604800 s (7x24)
```

### `lbm-soak` CLI

| Command | Behaviour |
| --- | --- |
| `lbm-soak run --seconds N [--sample-ms M] [--max-rss-growth-bytes B] [--out DIR] [--json] [--quiet]` | Run a soak. `--seconds N` (`N > 0`) is required. Writes pretty `DIR/report.json` with `--out`; prints JSON with `--json`, otherwise a human summary. Progress lines go to stderr at most every 10 s plus one completion line; `--quiet` suppresses them. `--flag=value` forms are accepted. |
| `lbm-soak check --report FILE` | Parse `FILE` as `lbm-soak-report/1` (unknown or missing fields rejected), validate invariants and recompute `gate_eligible` from the raw fields. Exit 0 when valid, 1 otherwise. |
| `lbm-soak --help` | Usage. |

Exit status of `run` is 0 whenever the soak completed and the report was
produced, **even when `gate_eligible` is false**; `gate_eligible` (and
`lbm-soak check`) is the decision field. Exit 1 means invalid arguments or an
internal error (report could not be written, workload could not be built).

### `scripts/soak.sh`

| Option | Meaning |
| --- | --- |
| `--hours H` | Requested duration in hours (default `168` = 7×24; positive integer `<= 1000000`) |
| `--seconds N` | Requested duration in seconds; overrides `--hours` (positive integer; smoke runs) |
| `--sample-ms M` | RSS sampling interval in milliseconds (default `1000`) |
| `--out DIR` | Run directory (default `target/soak/<UTC timestamp>`) |
| `--release` | Run the `--release` build of the harness (recommended for the real 7×24 run) |
| `--dry-run` | Validate options and print the plan plus the gate-eligibility hint; runs nothing |
| `-h`, `--help` | Usage |

The real run invokes `cargo run -q -p lbm-soak -- run --seconds ... --sample-ms
... --out DIR` (adding `--release` to the cargo invocation when requested),
then prints the report path and whether the report says `gate_eligible: true`
or `false`.

## Report schema `lbm-soak-report/1`

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | string | Always `"lbm-soak-report/1"` |
| `target_seconds` | u64 | Requested duration (`--seconds`) |
| `measured_seconds` | u64 | Measured wall-clock duration of the soak loop, whole seconds |
| `required_seconds` | u64 | Constant `604800` (7 × 24 × 3600) the gate compares against |
| `iterations` | u64 | Loop iterations |
| `verifications` | u64 | Full `verify()` calls performed (equals `iterations`) |
| `executions` | u64 | Runtime execution attempts |
| `cache_hits` | u64 | Verification requests served from `VerificationCache` |
| `cache_misses` | u64 | Verification requests that ran the verifier (`cache_hits + cache_misses == iterations`) |
| `registry_objects` | u64 | Module entries in the registry reloaded from disk |
| `registry_bytes` | u64 | Total bytes of all files in the temporary registry directory before cleanup |
| `registry_reload_ok` | bool | Reloaded registry validated and equalled the in-memory registry |
| `rss_available` | bool | RSS sampling worked at start, during the run and at the end |
| `rss_start_bytes` | u64 | RSS at loop start (0 when unavailable) |
| `rss_end_bytes` | u64 | RSS at loop end (0 when unavailable) |
| `rss_peak_bytes` | u64 | Peak sampled RSS (0 when unavailable) |
| `rss_growth_bytes` | i64 | `rss_end_bytes - rss_start_bytes`, signed (0 when unavailable) |
| `rss_growth_limit_bytes` | u64 | Growth ceiling; default `33554432` (32 MiB), `--max-rss-growth-bytes` |
| `latency_p50_us` | u64 | Median iteration latency, microseconds, nearest-rank |
| `latency_p99_us` | u64 | P99 iteration latency, microseconds, nearest-rank |
| `latency_max_us` | u64 | Slowest iteration, microseconds, exact over all iterations |
| `drift.module_hash_stable` | bool | Module hashes never changed |
| `drift.verdicts_stable` | bool | Verification verdicts never changed |
| `drift.evidence_digest_stable` | bool | Normalized evidence digests never changed |
| `failures` | array of string | Unexpected failures; empty is required for eligibility |
| `gate_eligible` | bool | Recomputed decision field (see below) |

`gate_eligible` is true only when **all** of the following hold, and both
`lbm-soak` and `lbm-soak check` recompute it from the raw fields:

* `measured_seconds >= 604800`;
* `failures` is empty;
* `drift.module_hash_stable`, `drift.verdicts_stable` and
  `drift.evidence_digest_stable` are all true;
* `rss_available` is true;
* `rss_growth_limit_bytes > 0` and `rss_growth_bytes <= rss_growth_limit_bytes`;
* `verifications > 0` and `executions > 0`.

`lbm-soak check` additionally enforces internal invariants: schema and
`required_seconds` constants, `target_seconds > 0`,
`measured_seconds >= target_seconds`, `verifications == iterations`,
`cache_hits + cache_misses == iterations`, `executions <= iterations`,
`latency_p50_us <= latency_p99_us <= latency_max_us`,
`rss_peak_bytes >= max(rss_start_bytes, rss_end_bytes)`,
`rss_growth_bytes == rss_end_bytes - rss_start_bytes` (and all-zero RSS fields
when `rss_available` is false), failure accounting (`failures` empty implies
`executions == iterations`, all drift flags true and `registry_reload_ok`), and
that the stored `gate_eligible` equals the recomputed value.

## Gate integration (`stage2-soak`)

`crates/lbm-release-gate` reads `tests/soak/report.json` as optional evidence
for `stage2-soak` (`evaluate_soak` in the release-gate crate):

* **Absent** — the check stays `Open` ("sustained soak not performed").
* **Malformed** — wrong `schema` (anything other than `lbm-soak-report/1`), a
  non-object `drift`, or a missing/mistyped field makes the check `Fail`.
* **Well-formed but below threshold** — the check stays `Open`, with a detail
  string showing `measured_seconds` against 604,800, `required_seconds`,
  failures, RSS availability/growth/limit, the three drift flags,
  verifications/executions and `gate_eligible`. The committed 8-second smoke
  report lands here by design.
* **Pass** — only when `gate_eligible` is true, `measured_seconds >= 604800`,
  `required_seconds >= 604800`, `failures` is empty, `rss_available` is true,
  `rss_growth_limit_bytes > 0` and `rss_growth_bytes <= rss_growth_limit_bytes`,
  all three drift booleans are true, and `verifications > 0` and
  `executions > 0`.

So the gate requires a valid `lbm-soak-report/1` document whose own
`gate_eligible` is true and whose raw fields satisfy the same predicate;
`lbm-soak check` additionally enforces the internal-consistency invariants
listed above (which the gate does not repeat), so reviewers should run
`cargo run -q -p lbm-soak -- check --report tests/soak/report.json` before
accepting a passing report. `check` validates consistency, not authenticity:
the report is not signed, so a hand-edited but self-consistent JSON document
would pass. Gate evidence therefore also needs the run artifact and host log
(measured wall-clock span, host identity, process lifetime) to be reviewed by
a human. The committed smoke report must never be promoted to gate evidence.

## Launching the real 7×24 soak

```sh
# Recommended: release profile, keep the run directory for evidence
./scripts/soak.sh --release --hours 168 --out tests/soak-7x24
# The script prints the report path and the gate_eligible verdict at the end.
cargo run -q -p lbm-soak -- check --report tests/soak-7x24/report.json
```

Over 7 days the harness prints one progress line every 10 s (about 60,480
lines on stderr); redirect stderr to a log file on the reference host if you
want a wall-clock trace alongside the report. The registry is stored under the
system temporary directory (`lbm-soak-registry-<pid>-<seq>-<nanos>`) and
removed at the end; it does not grow unboundedly because verification records
are pruned to 64 and the three example modules are registered once each.

What to watch:

* `measured_seconds` — must be at least 604,800; a run that is killed early
  produces no report at all.
* `failures` — any entry makes the report ineligible; the first entries name
  the failing example and step.
* `drift.*` — a flipped flag means the canonical module hash, the verifier
  verdict or the execution evidence changed under constant inputs; treat it as
  a correctness finding, not a flake.
* `rss_growth_bytes` vs `rss_growth_limit_bytes` (32 MiB default) and
  `rss_peak_bytes` — sustained growth points at a leak or unbounded buffer.
  Latency samples (2 MiB), the registry and the example workload are allocated
  or bounded so harness bookkeeping alone should not approach the limit.
* `latency_p50_us` / `latency_p99_us` / `latency_max_us` — drift across a long
  run is a performance regression signal; the report stores only the final
  distribution, so correlate with the progress log if p99 moves.
* `cache_hits` / `cache_misses` — should be `iterations - 3` and `3`; other
  values mean the workload changed.
* `registry_objects`, `registry_bytes`, `registry_reload_ok` — `3` objects and
  `true` on a healthy run.

Triage: if `gate_eligible` is false, read the `not eligible:` reasons printed
by the CLI (or run `lbm-soak check`); for a failed run inspect `failures`. Do
not "fix" a failing report by editing JSON — `check` will reject inconsistent
edits, and a consistent forgery is not evidence. Refresh the committed smoke
report only with a fresh real run (`./scripts/soak.sh --seconds 8 --sample-ms
500 --out tests/soak`) and say so in `CHANGELOG.md`.

## Platform RSS notes

| Platform | Method | Notes |
| --- | --- | --- |
| Linux | `/proc/self/statm` field 2 (resident pages) × page size from `/proc/self/auxv` `AT_PAGESZ` (fallback 4096) | Page-size independent (4 KiB and 64 KiB pages) |
| macOS | `/bin/ps -o rss= -p <pid>` (KiB × 1024) | If `ps` cannot be spawned (for example a restricted sandbox that denies process inspection), falls back to `/usr/bin/footprint <pid>` and then `/usr/bin/vmmap --summary <pid>`, reading the process's `Footprint` / `Physical footprint` (`phys_footprint`, Apple's resident-memory measure used for memory limits). The committed smoke report was produced on macOS with the `footprint` fallback, so its RSS figures are physical footprint, not `ps` RSS. |
| Windows | `powershell -NoProfile -NonInteractive -Command "(Get-Process -Id <pid>).WorkingSet64"` (bytes) | Working set in bytes; the PowerShell helper is spawned once per sample like `ps` on macOS. If PowerShell cannot be spawned or prints anything other than a positive integer, sampling fails (`rss_available: false`, never gate eligible). |
| Others | none | `sample_rss_bytes()` returns `None`: the soak still runs, RSS fields are `0`, `rss_available` is `false`, and `gate_eligible` is `false`. Crate tests pass by asserting that shape. |

The macOS (`ps`/`footprint`) and Windows (PowerShell) helpers are spawned once
per sample (a few milliseconds); at the default 1,000 ms interval this is
negligible relative to a single soak process. Sampling happens inline between iterations, so the one or
two iterations that overlap a sample can appear as outliers in
`latency_max_us` (this is why the 8-second smoke reports a millisecond-scale
maximum next to a 102 µs median).

## Committed smoke evidence

`tests/soak/report.json` is a real 8-second debug-profile run from this
repository (`./scripts/soak.sh --seconds 8 --sample-ms 500 --out tests/soak`)
on macOS (aarch64). Values are host- and load-dependent; tests assert the
schema, invariants and `gate_eligible: false`, not byte equality. The snapshot
records: `iterations=66138`, `verifications=66138`, `executions=66138`,
`cache_hits=66135`, `cache_misses=3`, `registry_objects=3`,
`registry_bytes=8203`, `registry_reload_ok=true`, `rss_available=true`,
`rss_start_bytes=1605632`, `rss_end_bytes=3162112`,
`rss_peak_bytes=3162112`, `rss_growth_bytes=1556480`,
`latency_p50_us=102`, `latency_p99_us=143`, `latency_max_us=12168`, all drift
flags true, `failures=[]`, `gate_eligible=false`.

## What remains open

* Actually running the soak for 604,800 seconds on the reference host and
  reviewing the resulting report (the report itself cannot prove its own
  wall-clock duration or host).
* CPU-utilisation sampling: `lbm-soak-report/1` records RSS, latency, registry
  size and drift, not CPU time.
* OS-level faults under sustained load (process kill, disk full, network
  partition) and real sanitized traffic; those remain with
  [CHAOS-CAMPAIGN.md](../security/CHAOS-CAMPAIGN.md) and
  [production-validation.md](production-validation.md).

See also [production-validation.md](production-validation.md) §Stage 2,
[RELEASE-GATE.md](../security/RELEASE-GATE.md), [slo-baseline.md](slo-baseline.md),
[`crates/lbm-soak/src/lib.rs`](../../crates/lbm-soak/src/lib.rs) and
[`scripts/soak.sh`](../../scripts/soak.sh).
