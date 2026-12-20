# Stage 2 fault-injection campaign

The individual fail-closed paths already have unit tests. This campaign drives
the most security-relevant ones through **one reproducible run** and emits an
`lbm-chaos-campaign/1` report, so the Stage 2 exit criterion "all fail-closed
paths hold under injection" has a single evidence artifact.

> Boundary first: this is the **fault-injection half** of Stage 2 only. It does
> not perform the 7×24 soak (RSS/CPU/latency drift, registry growth, cache hit
> rate), and it does not close Stage 2. ADR-020 (external review) and ADR-023
> (72-hour fuzz) remain waived.

## Run it

```sh
cargo run -p lbm-chaos -- --out target/chaos
```

Expected summary:

```text
chaos campaign: pass=true cases=13 fail_closed=13 escapes=0
```

Exit status is nonzero when any case fails closed. The committed evidence is
`tests/chaos/report.json`; the three CI tests in `tests/suite/tests/chaos.rs`
re-run the campaign, check that authority faults never reach the host, and
verify the committed report is current.

## Injected faults

| Case | Class | Injection | Fail-closed assertion |
| --- | --- | --- | --- |
| `binary-truncated-header` | binary | truncate a canonical module to 8 bytes | parser rejects |
| `binary-truncated-section` | binary | remove the final 8 bytes | parser rejects |
| `binary-corrupt-magic` | binary | flip a magic byte | parser rejects |
| `capsule-truncated-header` | capsule | truncate the wire header by one byte | decoder rejects |
| `capsule-corrupt-magic` | capsule | flip a magic byte | decoder rejects |
| `registry-truncated-index` | registry | truncate the persisted index | decoder rejects |
| `registry-partial-temp` | registry | stale half-written index/object temps | previous index intact; temps swept |
| `registry-writer-lock` | registry | hold lock, then leave an orphaned lock | concurrent/orphan writers denied; index unchanged |
| `capability-expired` | capability | host clock at grant expiry | `CAPABILITY_EXPIRED`, host calls 0 |
| `capability-revoked` | capability | revocation class marked revoked | `CAPABILITY_REVOKED`, host calls 0 |
| `capability-no-clock` | capability | timed grant with no host clock | `CAPABILITY_EXPIRED`, host calls 0 |
| `deadline-blocking-host` | deadline | host sleeps 40 ms inside a 5 ms guard | `TIMEOUT`, no recorded emission |
| `deadline-cooperative-host` | deadline | host refuses 25 ms work with 5 ms left | `TIMEOUT`, host work 0 |

The blocking-host case **does** invoke the host once (`host_calls=1`): the host
ignores the deadline and sleeps. The fail-closed property is that the overrun
call's emission is discarded, so no side effect is recorded. All other
capability and deadline cases reach zero host calls.

## Triage

1. If a case reports `escapes>0`, treat it as a security finding. Check whether
   the rejection path changed or whether a host call was reached before the
   authority check.
2. Reproduce with `cargo run -p lbm-chaos -- --out target/chaos`; the report
   records the observed status and host-call count for each case.
3. Refresh `tests/chaos/report.json` only after the underlying behavior is
   understood, and record the reason in `CHANGELOG.md`.

## What remains open

* 7×24 soak on a reference host (RSS, CPU, latency distribution, registry
  growth, cache hit rate, state drift).
* Fault injection at OS/process level: killed processes mid-write, disk full,
  filesystem permission changes, network partition between registry and broker.
* Real agent traffic and real host clocks under load.
* The written waivers in ADR-020 and ADR-023.

See also [production-validation.md](../guide/production-validation.md) §2 and
[registry durability tests](../../tests/suite/tests/registry_durability.rs).
