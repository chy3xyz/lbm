# Stage 4 data flywheel: rejected plans become regression seeds

`docs/guide/production-validation.md` defines Stage 4 as feeding sanitized
rejection samples back into the fuzz corpus and publishing a transparency
report. `lbm-flywheel` closes the **local** half of that loop using evidence the
repository already has: the committed prompt-injection red-team corpus.

## Why this is a flywheel

The red-team corpus is a set of rejected agent plans at the commit-zone
gateway. Each plan is untrusted output that the verifier refused. Rather than
throwing those rejections away, the flywheel:

1. lowers each plan through the **same** `ProgramPlan → lower_plan →
   canonicalize` path the gateway uses;
2. deduplicates by canonical module bytes (identical modules caused only by
   differing resource limits are collapsed);
3. keeps up to two distinct seeds per attack family;
4. commits them under `fuzz/corpus/{parser,verifier}/seed-flywheel-*.bin`, where
   `scripts/fuzz-targets.sh` already picks up every `seed-*.bin`;
5. replays every committed seed through both fuzz boundaries, so a seed that
   violates a parser/verifier invariant fails the campaign.

Over time, every new class of rejected attack can be added to the red-team
baseline, re-derived, and permanently exercised by fuzzing. That is the local
feedback loop: rejection evidence becomes regression coverage.

## Running it

```sh
# Derive seeds from the red-team baseline and write corpus + report + transparency doc
cargo run -p lbm-flywheel -- --root . --write

# Verify committed seeds match the manifest and replay them (default with no flags)
cargo run -p lbm-flywheel -- --root . --check --replay

# Regenerate the transparency report from committed reports only
cargo run -p lbm-flywheel -- --root . --transparency

# Machine-readable manifest
cargo run -p lbm-flywheel -- --root . --json
```

`--write` is deterministic: re-running it produces byte-identical seeds,
`tests/flywheel/report.json` and `docs/TRANSPARENCY.md`. Never hand-edit the
generated seeds or report; regenerate them and review the diff.

## What the manifest records

`tests/flywheel/report.json` is an `lbm-flywheel-report/1` document with, for
each seed: its id (`fw-<family>-<index>`), attack family, source case id,
canonical module hash, SHA-256 of the seed bytes and byte length. Aggregate
counts include source cases consumed and duplicates collapsed. Five suite tests
assert the committed report equals a fresh derivation, that every seed matches
its digest and replays through both boundaries, that tampering fails the check,
and that the transparency report is present and evidence-honest.

## Transparency report

`docs/TRANSPARENCY.md` is generated from the committed campaign reports — the
release gate, red-team, chaos, release-integrity and SLO reports plus the
flywheel manifest. It shows each signal with its source file and records the
written waivers (ADR-020 external review, ADR-023 72-hour fuzz) alongside the
still-open items (real traffic, soak, rollout, live release trust). Missing
reports are rendered as `n/a` rather than assumed to pass.

The report is an **evidence snapshot**, not a live measurement and not a
production claim. Regenerate it with `--transparency` after any campaign
report changes.

## Honest boundaries

* Seeds come from **synthetic** red-team plans, not captured production
  traffic. This does not close Stage 1's real-traffic requirement.
* Replay proves the seeds do not violate parser/verifier invariants; it does
  not prove the verifier is free of bypasses. That remains with external review
  (ADR-020) and fuzzing (ADR-023).
* The flywheel does not run the campaigns or extend their scope. It only
  reuses their committed output.

See also [RELEASE-GATE.md](RELEASE-GATE.md),
[RED-TEAM-CORPUS.md](RED-TEAM-CORPUS.md), the
[transparency report](../TRANSPARENCY.md) and
[production-validation.md](../guide/production-validation.md).
