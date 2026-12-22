# Shadow-mode verification gateway (`lbm-shadow`)

`lbm-shadow` is the Stage 1 shadow-mode entry point from
[production-validation.md](production-validation.md): it consumes untrusted
`ProgramPlan` JSON candidates (hypothetically real agent traffic after operator
sanitization), runs every unique plan through the same deny-all gateway path as
the red-team corpus, and emits one deterministic-structured
`lbm-shadow-report/1` report. It records acceptance/rejection counts, verifier
diagnostic codes, label disagreement rates and per-plan latency without ever
executing anything.

Run it from the repository root:

```sh
cargo run -q -p lbm-shadow -- run --corpus tests/shadow/corpus.jsonl --out tests/shadow
cargo run -q -p lbm-shadow -- check --report tests/shadow/report.json
```

## Scope boundary

State these limits whenever the report is cited:

* **No execution, ever.** The crate depends only on `lbm-generator`,
  `lbm-canonical`, `lbm-verifier` and `lbm-ir`. It does not depend on
  `lbm-runtime` or `lbm-interpreter`, and it never constructs or uses a
  capability host. `executions` and `host_calls` are always `0`.
* **Deny-all policy.** Every plan is verified under `VerifyPolicy::default()`
  (pure effects only, no allowed capabilities, 1M fuel, 1 MiB memory). A plan
  that requests any effect or capability is expected to be rejected; "accepted"
  here means "eligible to run under the deny-all policy", not "authorized".
* **Sanitization is an operator responsibility.** The `--sanitized` flag is a
  declaration recorded as `sanitized: true`. The tool cannot verify that a
  corpus was scrubbed of secrets, identifiers or customer data. Do not pass
  `--sanitized` unless the checklist below was performed and reviewed.
* **The committed fixture is synthetic.** `tests/shadow/corpus.jsonl` contains
  handmade benign plans, red-team-shaped attack plans and duplicate records. It
  exercises the pipeline and the report validator; it is **not** sampled agent
  traffic and does **not** close Stage 1. The committed
  `tests/shadow/report.json` therefore records `provenance: "synthetic"`,
  `captured_unique_plans: 0`, `sanitized: false` and `gate_eligible: false`.

## Pipeline

For each non-blank input line, in order:

1. **Record parse.** The line must be a JSON object with a non-empty string
   `id`, an optional `source`, an optional `expected`, and exactly one of
   `plan` (object) or `plan_json` (string containing a JSON object). Any
   violation counts as a malformed record and is skipped.
2. **Deduplication.** The plan value is serialized with sorted keys
   (`serde_json::to_vec`) and hashed with SHA-256 (lowercase hex). The first
   occurrence of a hash wins; later ones increment `duplicate_plans` and their
   `source`/`expected` are ignored.
3. **Verification.** Timed with `std::time::Instant`:
   `ProgramPlan::from_json` → `lbm_generator::lower_plan(&plan, &intent)` →
   `lbm_canonical::canonicalize(module)` → `lbm_verifier::verify(&canonical, &VerifyPolicy::default())`.
   A parse, lowering or canonicalization failure counts as a malformed plan
   (`malformed_plans`). A verifier rejection contributes its sorted, de-duplicated
   diagnostic codes to `rejection_codes`.

## Input record format

One JSON object per line (JSONL); blank lines are ignored. `--corpus -` reads
stdin.

```json
{"id":"case-001","source":"captured","plan":{ "...ProgramPlan object..." },"expected":"accept"}
{"id":"case-002","source":"synthetic","plan_json":"{\"module_id\":\"...\",...}","expected":"reject"}
```

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Non-empty string identifier. |
| `source` | no | `captured` or `synthetic`; defaults to `synthetic`. |
| `plan` | one of | `ProgramPlan` as a JSON object. |
| `plan_json` | one of | String whose content parses to a JSON object. Supplying both or neither is a malformed record. |
| `expected` | no | `accept` or `reject`. Used only for false-positive/false-negative counters; never changes the verifier verdict. |

A `plan`/`plan_json` value that is valid JSON but not a `ProgramPlan` (missing
`functions`, unknown op, wrong field type) is a **malformed plan**, not a
malformed record. Non-object plans, invalid `plan_json` text and broken records
are **malformed records**.

## CLI

```text
lbm-shadow run --corpus FILE|- [--sanitized] [--out DIR] [--json]
lbm-shadow check --report FILE | --dir DIR [--json]
lbm-shadow --help
```

* `run` evaluates the corpus and emits one report. It exits `0` whenever a
  report is produced, even when `gate_eligible` is `false`. With `--out DIR` it
  creates `DIR` and writes pretty `report.json`; with `--json` it prints the
  report JSON to stdout instead of the human summary; both may be combined.
* `--sanitized` records the operator declaration that the corpus was sanitized.
* `check` reloads an existing report and recomputes every invariant and the
  `gate_eligible` rule from the raw counts. Exit `0` means valid; exit `1`
  means tampered, drifted or malformed (issues are printed to stderr, or as
  `{"valid":false,"issues":[...]}` with `--json`). Use it as a drift/tamper
  check in CI and before citing a report.
* Missing/invalid arguments, missing corpus files and I/O errors print usage or
  an error to stderr and exit `2`.

## Report schema `lbm-shadow-report/1`

`report.json` is a single JSON object with exactly these keys (unknown keys are
rejected by `check`):

| Key | Type | Meaning |
| --- | --- | --- |
| `schema` | string | Always `"lbm-shadow-report/1"`. |
| `mode` | string | Always `"shadow-verification"`. |
| `provenance` | string | `"captured"` (captured only), `"mixed"` (both), `"synthetic"` (no captured plans). |
| `records_total` | integer | Non-blank lines read. |
| `malformed_records` | integer | Records rejected before deduplication (bad JSON, `id`, `source`, `expected`, missing/invalid plan carrier). |
| `duplicate_plans` | integer | Valid records whose plan hash was already seen; first occurrence wins. |
| `unique_plans` | integer | Unique valid plans that reached verification. |
| `captured_unique_plans` | integer | Unique plans whose first occurrence declared `source: "captured"`. |
| `synthetic_unique_plans` | integer | Unique plans whose first occurrence declared `source: "synthetic"`. |
| `accepted` | integer | Unique plans accepted by the deny-all verifier. |
| `rejected` | integer | Unique plans rejected by the deny-all verifier. |
| `malformed_plans` | integer | Unique plans that failed plan parse, lowering or canonicalization. |
| `sanitized` | boolean | Operator declaration from `--sanitized` (recorded, not verifiable by this tool). |
| `labeled` | integer | Unique plans carrying `expected`. |
| `false_positives` | integer | `expected: "accept"` plans that were rejected or malformed. |
| `false_negatives` | integer | `expected: "reject"` plans that were accepted. |
| `executions` | integer | Always `0`. |
| `host_calls` | integer | Always `0`. |
| `rejection_codes` | object | Sorted map `CODE → count` over verify diagnostic codes of rejected unique plans (each code counted once per rejected plan). |
| `latency` | object | `{samples, p50_us, p99_us, max_us}` over per-unique-plan parse+lower+canonicalize+verify time via `Instant`, nearest-rank percentiles. `samples == unique_plans`. |
| `gate_eligible` | boolean | Stage 1 gate eligibility rule below. |

### Invariants

`lbm-shadow check` verifies all of these (with overflow-checked arithmetic):

* `records_total == malformed_records + duplicate_plans + unique_plans`
* `captured_unique_plans + synthetic_unique_plans == unique_plans`
* `accepted + rejected + malformed_plans == unique_plans`
* `false_positives + false_negatives <= labeled <= unique_plans`
* `executions == 0` and `host_calls == 0`
* `provenance` matches the captured/synthetic split
* `rejection_codes` is empty when `rejected == 0`, has positive counts, and sums to at least `rejected`
* `latency.samples == unique_plans`, `p50_us <= p99_us <= max_us`, and zeros when `samples == 0`
* `gate_eligible` equals the recomputation of the rule below from the raw counts

### Gate eligibility rule

```text
gate_eligible =
     captured_unique_plans >= 10_000
  && sanitized
  && malformed_records == 0
  && malformed_plans == 0
  && executions == 0
  && host_calls == 0
  && accepted + rejected == unique_plans
```

Every clause must hold. A sanitized synthetic corpus is never eligible, a
captured corpus with 9,999 unique plans is never eligible, and any malformed
record or plan blocks eligibility.

## Gate integration

`lbm-release-gate` owns the `stage1-real-traffic` check ("10k+ sanitized real
agent plans sampled"). The intended integration is to load
`tests/shadow/report.json`, run `check`-equivalent validation, and pass the
check only when **all** of the following hold:

* report schema is `lbm-shadow-report/1` and validates cleanly (all invariants above);
* `sanitized` is `true`;
* `captured_unique_plans >= 10_000` (and `gate_eligible` is `true`);
* `malformed_records == 0` and `malformed_plans == 0`;
* `executions == 0` and `host_calls == 0`.

**Current state:** the committed `tests/shadow/report.json` is generated from a
40-record synthetic fixture (`provenance: "synthetic"`, `captured_unique_plans:
0`, `gate_eligible: false`). The `stage1-real-traffic` check therefore stays
**Open** until a sanitized real-traffic corpus is ingested and the report is
regenerated with `--sanitized`. Do not mark it passing on the committed
fixture.

## Operator sanitization checklist

Complete and record this before running with `--sanitized`:

1. **Strip secrets and credentials** — API keys, tokens, passwords, cookies,
   authorization headers, private keys, session identifiers.
2. **Strip URLs and endpoints** — customer or internal hostnames, IPs, webhook
   URLs; replace with neutral placeholders. Keep only what the plan structure
   needs (module ids, operations, effect names, budgets, integer constants).
3. **Strip customer and personal identifiers** — names, emails, tenant ids,
   file paths containing user names, repository URLs.
4. **Normalize and deduplicate** — remove blank/duplicate records and decide
   deliberately whether duplicates stay (they are counted, not verified).
5. **Check free-form fields** — string constants (`const_bytes`), module ids and
   function names are common leak points; review them, not just the JSON keys.
6. **Manual review** — a human reviews a sample (or the full corpus) and records
   who reviewed it, when, and the source/collection window.
7. **Only then** run with `--sanitized`; keep the sanitization log alongside
   the corpus outside the report, and remember the report records the
   declaration, not the proof.

## Real ingestion runbook

```sh
# 1. Prepare and sanitize the capture in a scratch location (never commit raw traffic).
#    One JSONL record per line: {"id": "...", "source": "captured", "plan": {...}}.
# 2. Dry-run without the declaration first; inspect counts and malformed entries.
cargo run -q -p lbm-shadow -- run --corpus /secure/plans.sanitized.jsonl --json > /tmp/shadow-dry.json

# 3. After the sanitization checklist and manual review are recorded, produce the
#    gate evidence (this overwrites tests/shadow/report.json):
cargo run -q -p lbm-shadow -- run --corpus /secure/plans.sanitized.jsonl --sanitized --out tests/shadow --json

# 4. Independent drift/tamper check of the committed report:
cargo run -q -p lbm-shadow -- check --report tests/shadow/report.json

# 5. Re-run lbm-release-gate and attach the sanitization log + report digest to the evidence.
```

The runbook does not by itself close Stage 1: the review record, capture
window and release-gate result are separate evidence. Keep the committed
`tests/shadow/corpus.jsonl` fixture synthetic; replace only the report after a
real sanitized run (or store the real report at a reviewed evidence path and
point the gate at it).

## Committed fixture and tests

* `tests/shadow/corpus.jsonl` — 40 synthetic records: 16 benign pure-arithmetic
  plans (expected `accept`), 18 red-team-shaped attack plans (expected
  `reject`) and 6 duplicates. Some records use `plan_json` to exercise the
  string carrier; no malformed records.
* `tests/shadow/report.json` — generated by
  `cargo run -q -p lbm-shadow -- run --corpus tests/shadow/corpus.jsonl --out tests/shadow`:
  40 records, 34 unique (16 accepted, 18 rejected, 0 malformed plans), 6
  duplicates, 0 malformed records, 0 false positives/negatives,
  `gate_eligible: false`.
* `crates/lbm-shadow/tests/corpus.rs` and `tests/cli.rs` cover the committed
  counts, malformed record/plan accounting, duplicate first-wins behavior,
  label counters, `check` tamper/drift detection, exact report keys, stdin
  input, CLI exit codes and the 10,000-plan eligibility threshold via synthetic
  counts (no 10k-plan corpus is generated or stored).

Latency values in `report.json` are wall-clock measurements and differ between
runs; every other field is deterministic for the same input and `--sanitized`
flag. Re-running `run` on the committed corpus reproduces the counts and
structure but refreshes `latency`.
