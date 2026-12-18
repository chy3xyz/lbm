# ADR-017: Machine-readable CLI output, execution events and the diagnostic reference

Status: accepted (P1-3)

## Context

P1-3 named three observability gaps: only `inspect --json` produced JSON
(`verify`/`run`/`prove` printed text), the library had no event or metrics
hooks, and there was no single reference covering every `DiagCode`.

## Decision

1. **One stable JSON envelope for every CLI command.** Every command accepts
   `--json` and prints exactly one JSON document on stdout:
   `{ "schema": "lbm-cli/1", "command": "<name>", "ok": true|false, "data":
   <object|null>, "error": <string|null> }`. `command` is the stable name
   (`build`, `plan build`, `hash`, `inspect`, `verify`, `run`, `prove`,
   `wasm`, `capsule build`, `capsule inspect`, `registry add|list|instantiate|revoke`,
   `version`). Failures keep the envelope with `ok: false`, a message in
   `error` and the existing exit codes (`0` success, `1` rejected/refuted/
   traps/runtime errors, `2` usage errors). Command-specific payloads live in
   `data` and are documented in `docs/guide/observability.md`. The schema
   string is versioned; adding fields to `data` is a minor change, renaming or
   removing one bumps `schema`.
   * `inspect --json` now wraps the HumanView JSON document in the envelope's
     `data` field (previously the HumanView JSON was the whole stdout).
   * `run --json` captures the event trace in `data.events` (see below).
2. **Library-level execution events.** `lbm-interpreter` defines
   `ExecutionEvent { FunctionEntered, FunctionReturned, CapabilityRequested,
   TrapRaised, Finished }` and the object-safe `EventSink` trait
   (`on_event(&mut self, &ExecutionEvent)`). `execute_with_events` and the
   runtime's `run_with_events`, `run_with_inputs_and_events` and
   `run_function_with_events` deliver events; existing `execute`/`run*` use
   `NoopEventSink` and are unchanged. `Vec<ExecutionEvent>` implements
   `EventSink` as a convenient recording sink. Events are descriptive only:
   they never consume fuel, change the result, or grant authority; they are
   emitted without a new dependency (no `tracing`/`log` crate is added, and an
   embedder can forward them to whichever backend it uses).
3. **Diagnostic-code reference.** `docs/specification/DIAGNOSTICS-0.1.md`
   documents every `DiagCode` (grouped by binary/framing, semantic/typing,
   effects/capability/resources and integrity), and `DiagCode::ALL` was added
   to `lbm-core`. `tests/suite/tests/observability.rs` asserts that every
   code appears exactly once as a table row and that codes are unique upper
   snake case; adding a code without documenting it fails the test.

## Consequences

* Scripts and dashboards parse one schema across commands instead of
  screen-scraping text; text output stays the default for humans.
* `ok` mirrors the exit code, so a consumer can branch on either.
* Event callbacks run synchronously in the interpreter loop; embedders that
  need asynchronous metrics should buffer in their sink (or use
  `Vec<ExecutionEvent>` and ship it to a collector).
* Panics in a sink are the embedder's bug; the interpreter does not catch
  them (no `unsafe`, no unwinding tricks).
