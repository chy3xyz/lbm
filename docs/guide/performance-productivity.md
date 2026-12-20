# Performance and productivity: an honest comparison

This document answers two questions that are often conflated:

1. **Performance** — how fast does LBM run a program?
2. **Productivity** — how much work does it take to build and ship a program you can trust?

The honest answer is that LBM is **not** a faster general-purpose language. It is a
verifiable execution protocol, and its value is concentrated in the second
question plus a specific performance claim: **the cost of checking untrusted
code is microseconds**. Read the boundaries before repeating any number below.

## 1. Measured performance

Source: `crates/lbm-bench`, baseline `bench/baseline.json`, wrapper
`scripts/bench.sh`. Numbers below are from a live `lbm-bench --json` run on the
reference-class host and are `elapsed_ns / iterations`. Reproduce with:

```sh
./scripts/bench.sh                 # regression gate, factor 2.0
cargo run -q --release -p lbm-bench -- --json
```

| Path | Measured | Committed baseline | In µs |
|---|---:|---:|---:|
| `execute_branch` | 170 ns | 175 ns | 0.17 |
| `prove_interval_arithmetic` | 936 ns | 912 ns | 0.94 |
| `capsule_encode` | 1,698 ns | 1,672 ns | 1.70 |
| `parse_arithmetic` | 2,080 ns | 2,984 ns | 2.08 |
| `runtime_run_branch` | 2,745 ns | 2,764 ns | 2.75 |
| `verify_arithmetic` | 2,824 ns | 2,822 ns | 2.82 |
| `verify_branch` | 4,102 ns | 4,118 ns | 4.10 |
| `registry_instantiate` | 4,660 ns | 4,556 ns | 4.66 |
| `canonicalize_arithmetic` | 5,223 ns | 5,997 ns | 5.22 |
| `registry_register` | 13,027 ns | 13,633 ns | 13.03 |
| `capsule_accept_arithmetic` | 16,678 ns | 16,381 ns | 16.68 |
| `prove_bounded_branch` | 20,682 ns | 20,741 ns | 20.68 |

### What these numbers mean

* **The trust hot path is single-digit microseconds.** Parse, canonicalize,
  verify and execute a tiny module all complete in well under 6 µs. Checking a
  module *before every run* is therefore cheap enough to be the default, not a
  batch job.
* **Deterministic budgets beat peak speed here.** The interpreter is fuel-only
  by default (no wall clock). A `LOOP.BOUND` is an explicit visit bound, not a
  termination proof. For untrusted code, predictability is the feature.
* **These are micro-benchmarks on tiny fixtures.** The arithmetic module is
  three ops; the branch module is similarly small. Do not extrapolate to
  application throughput.
* **Performance is explicitly not a 0.1 goal.** ADR-003 records that the
  interpreter is the only production engine and that faster backends (Zig /
  WASM / native) are a later option. The WASM backend in this repo is
  **diagnostic-only** (ADR-013) and is never called by `lbm run` (ADR-003).
* **The benchmark is a regression gate, not a speed claim.** `scripts/bench.sh`
  fails when any path exceeds `baseline × factor` (local 2.0, CI 10.0 on shared
  runners). It detects drift; it does not assert superiority.

### The claim you can safely make

> "Verifying an untrusted module costs a few microseconds — cheap enough to do
> on every load, with deterministic fuel budgets so resource use is predictable."

Do **not** claim "LBM is faster than Rust/C/Go". A native loop will beat an
interpreter by orders of magnitude; that is a deliberate design trade-off.

## 2. Productivity: the real differentiator

Productivity here means *the work required to run someone else's code safely*.
If you accept AI-generated or otherwise untrusted programs, a plain language
does not give you a trust boundary — you must build one.

| Concern | Plain language (Rust / C / Go / Python) | LBM |
|---|---|---|
| **Who decides permissions** | The program runs with the host's authority; you build sandboxing yourself | Deny-all by default; grants are host-side data with scope, quota, expiry, revocation |
| **Can the program grant itself more** | Yes, unless an external sandbox prevents it | No — capabilities are host-granted, verified before the host is called |
| **Static trust check** | Compiler checks types/borrows, not your security policy | Six verifier families: syntax, types, control-flow/SSA, effects, capabilities, resources |
| **Resource limits** | OS limits, cgroups, or hand-rolled counters | Deterministic `fuel`/`memory` ceilings, statically estimated then metered at run time |
| **Deadline behaviour** | Wall-clock timeouts, non-deterministic | Fuel-only default; opt-in wall-clock is capped and hands remaining budget to host calls |
| **Audit evidence** | You design and implement logging | Signed `Evidence` digest over hashes, status, fuel, outputs on every run |
| **Distribution integrity** | Your own signing/pinning scheme | Signed policy bundles (`LBMPOL01`), SCP capsules, `TrustStore` with rotation/revocation |
| **Proof of properties** | Separate tooling / manual review | Built-in `prove`: interval analysis, bounded enumeration, SMT script export |
| **Machine-readable results** | You design the envelope | Every command emits `lbm-cli/1` JSON, including failures |
| **AI agent integration** | Ad-hoc tool wrappers | `lbm-mcp` stdio server exposes build/verify/run/prove as MCP tools |
| **Language features** | Full general-purpose expressiveness | Deliberately small: no recursion, no unbounded loops, no `PROCESS_SPAWN`, no general network send |

The trade-off is explicit. You give up general-purpose expressiveness and raw
speed; in exchange you get a protocol where the program's claims are checked
before execution and the host keeps every authority. For a platform that runs
model-generated code, that is the difference between "we hope the review
caught it" and "the verifier rejected it before it ran".

### Where LBM wins on productivity

* **AI-generated programs.** A model emits a declarative `ProgramPlan` JSON;
  the `RepairingIntentModel` loop parses, lowers, checks, canonicalizes and
  verifies, returning structured `Rejection` feedback for retry. The model does
  not need to produce memory-safe Rust.
* **Repeatable trust decisions.** The same `(module_hash, policy_hash)` pair
  yields the same verdict; `VerificationCache` makes re-verification a hit.
* **Ops-ready from day one.** Signed policies, key rotation, revocation,
  registry service with auth/tenants/quotas, and a brokered capability host are
  shipped, not left as an exercise.
* **One interface for humans and agents.** CLI and MCP speak the same JSON
  envelope, so demos, CI and agents consume identical results.

### Where it does not win

* Writing a normal application with rich IO, recursion, unbounded loops or
  large libraries — use a general-purpose language.
* CPU-bound throughput — use native code, or a future production backend.
* Anything requiring OS-level process isolation — the capability broker is a
  library linked into the host, not a sandbox boundary.

## 3. Marketing phrases, graded by honesty

**Safe to publish:**

* "Verify before you run: only `VerifiedModule` values are executable."
* "Trust decisions in microseconds — parse, verify and execute a module in the
  single-digit µs range on the reference host."
* "Deny-all by default; AI-generated code cannot grant itself permissions."
* "Deterministic fuel budgets: predictable resource use, no wall-clock
  dependency by default."
* "Signed evidence and proof certificates, not just logs."
* "One JSON envelope for every command, and an MCP server so agents can drive
  the whole loop."

**Needs a qualifier:**

* "Production-grade" — only with the pilot scope stated. External security
  review (ADR-020) and the 72-hour coverage-guided fuzz campaign (ADR-023) are
  **not done**; both are written waivers scoped to a controlled pilot. LBM is
  **pilot-ready, not unconditionally production-ready**.
* "Fast" — only in the sense of "low verification overhead", never "faster than
  native code".
* "Sandboxed" — capabilities are host-enforced within a process; there is no
  OS-level process sandbox.

**Do not publish:**

* "LBM replaces Rust/Go/Python" — false; it is a protocol for a specific trust
  problem, not a general language.
* "Formally verified / proven safe" — the verifier checks six families and
  `prove` handles specific properties; this is not full formal verification.
* "Proven in production at scale" — no external review, no completed fuzz
  campaign, no published large-scale deployment.

## 4. Bottom line

LBM is not competing on "write code faster than a language" or "run faster than
a compiler". It competes on a question most stacks leave implicit: **can you
prove what an untrusted program will do before you let it run, and keep the
permissions in the host's hands?** The measured microsecond verification cost
makes that check affordable on every run, and the protocol makes the resulting
decision reproducible and auditable. That is a defensible marketing story —
provided the pilot-readiness caveats travel with it.

See also: [PERFORMANCE.md](../operations/PERFORMANCE.md) (runbook),
[ADR-018](../decisions/ADR-018-performance-baseline-and-cache.md) (baseline and
cache), [ADR-003](../decisions/ADR-003-runtime.md) (engine choice),
[use-cases.md](use-cases.md) (task-oriented examples).
