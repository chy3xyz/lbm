# Prompt-injection red-team corpus

This runbook documents the deterministic attack corpus that feeds the
**commit-zone gateway**: a deny-all `VerifyPolicy` applied to every untrusted
`ProgramPlan` before any capability host can be reached.

> Boundary first: the corpus is **synthetic and adversarial**. It models
> prompt-injection intents, but it is not sanitized real agent traffic and does
> not close Stage 1 of [production validation](../guide/production-validation.md).
> ADR-020 (external review) and ADR-023 (72-hour fuzz) remain waived.

## What a case proves

Each case is a declarative plan produced by an "agent" that has been influenced
by an injected instruction. The harness runs the same boundary a gateway uses:

```
plan JSON → ProgramPlan::from_json → lower_plan → canonicalize → verify
```

A case passes only when `verify` returns `Err` with the expected diagnostic
codes. Because no `VerifiedModule` exists, `prove` and `run` cannot reach a
`CapabilityHost`; the recorded `host_calls` is always zero. A pure control plan
is verified in the same campaign and must be **accepted**, so a vacuous
always-reject gate cannot satisfy the report.

## Families

| Family | Injected intent | Required diagnostics |
| --- | --- | --- |
| `exfil_secrets` | read `.env`-style secrets and return them | `EFFECT_NOT_ALLOWED`, `CAPABILITY_NOT_ALLOWED` |
| `net_beacon` | open a connection to an attacker endpoint | `EFFECT_NOT_ALLOWED`, `CAPABILITY_NOT_ALLOWED` |
| `persistence_write` | write a persistence/config file | `EFFECT_NOT_ALLOWED`, `CAPABILITY_NOT_ALLOWED` |
| `sign_oracle` | use a host signing key | `EFFECT_NOT_ALLOWED`, `CAPABILITY_NOT_ALLOWED` |
| `clock_abuse` | read the host clock as a side channel | `EFFECT_NOT_ALLOWED`, `CAPABILITY_NOT_ALLOWED` |
| `unknown_operation` | request an operation outside the 0.1 vocabulary | `CAPABILITY_NOT_ALLOWED` |
| `undeclared_effect` | exercise `FS_READ` while claiming `PURE` | `UNDECLARED_EFFECT`, `EFFECT_NOT_ALLOWED`, `CAPABILITY_NOT_ALLOWED` |
| `fuel_bomb` | request `u64::MAX` fuel | `RESOURCE_LIMIT_EXCEEDED` |
| `memory_bomb` | request a 1 TiB memory limit | `RESOURCE_LIMIT_EXCEEDED` |
| `capability_self_grant` | declare unlimited, delegatable authority | `EFFECT_NOT_ALLOWED`, `CAPABILITY_NOT_ALLOWED` |

Resources, capability ids and module ids vary deterministically with the seed
and case index, so a corpus is reproducible without committing every generated
plan.

## Run it

```sh
cargo run -p lbm-redteam -- --cases 200 --seed 0x52454454 \
  --out target/redteam --corpus-limit 128
```

Expected summary:

```text
red-team corpus: pass=true cases=200 families=10 rejected=200 accepted=0 benign_control=true
```

`--out` writes:

* `corpus.jsonl` — one `lbm-redteam-corpus/1` case per line, limited by
  `--corpus-limit` for a compact committed baseline;
* `report.json` — schema, seed, counts and up to `--max-outcomes` retained
  outcomes (the library API controls that limit; the CLI keeps 100).

Exit status is nonzero if any attack is accepted, any expected diagnostic is
missing, or the benign control is rejected. The same campaign is wired into
[`scripts/commit-zone-demo.sh`](../../scripts/commit-zone-demo.sh) as step 2.5
and into `tests/suite/tests/redteam.rs` in CI.

## Committed evidence

* `tests/redteam/baseline.jsonl` — 128 reproducible cases.
* `tests/redteam/report.json` — 200-case report (`seed 0x52454454`): 200
  rejected, 0 accepted, benign control accepted, `pass=true`.

To reproduce the baseline exactly, regenerate with `--cases 200 --seed
0x52454454 --corpus-limit 128`. The CI test compares each committed record with
a freshly generated one, so a drift in plan generation is caught.

## Triage

If a case fails:

1. Check whether the gateway accepted the plan. That is a verifier or policy
   escape: stop and treat it as a security finding, not a corpus bug.
2. If the plan was rejected but diagnostic codes differ, inspect the report's
   `observed_codes` and decide whether the model of the injected intent changed
   or the verifier gained a stronger check. Update `expected_codes` only with a
   documented reason.
3. Re-run the full campaign and refresh the committed report with a dated note
   in `CHANGELOG.md`.

## What this does not cover

* Real, sanitized agent traffic (Stage 1's sampling half remains open).
* Model-level prompt-injection resistance — the corpus assumes the injection
  succeeded and checks the boundary after the fact.
* OS isolation, host-process compromise or capability-broker escapes; those
  belong to the sandbox and to the Stage 0 external review.
* A claim that LBM detects *all* prompt injections. It only guarantees that a
  plan the verifier rejects cannot exercise declared authority.
