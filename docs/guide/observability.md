# Observability Guide — CLI JSON, Execution Events, Diagnostics

Status: implemented (ADR-017). Code: `crates/lbm-cli/src/main.rs`,
`crates/lbm-interpreter/src/lib.rs`, `crates/lbm-runtime/src/lib.rs`,
`crates/lbm-core/src/lib.rs`. Tests: `crates/lbm-cli/tests/cli.rs`,
`tests/suite/tests/observability.rs`.

## 1. CLI JSON envelope

Every command accepts `--json` and prints **one** JSON document to stdout:

```json
{"schema":"lbm-cli/1","command":"verify","ok":true,"data":{...},"error":null}
```

* `schema` — `lbm-cli/1`. Adding fields under `data` is a minor change;
  renaming/removing a field bumps the schema string.
* `command` — stable command name.
* `ok` — mirrors the process exit code (`true` for exit 0, `false` for 1/2).
* `data` — command payload object, or `null` when nothing could be produced.
* `error` — error message when `ok` is `false`, otherwise `null`.

Exit codes stay text/JSON-independent: `0` success, `1`
rejected/refuted/trapped/runtime error, `2` usage error.

### Per-command `data`

| Command | `data` fields |
|---------|---------------|
| `build` | `example`, `output`, `module_hash`, `size`, `sections[{name,code}]` |
| `plan build` | `output`, `mode` (`ir`/`binary`), `module_hash`, `size`, `sections[{name,code}]` |
| `hash` | `module_hash`, `module_id`, `version`, `size`, `sections[{name,code}]` |
| `inspect` | the HumanView JSON document (`module_hash`, renderings, report when a policy was given) |
| `verify` | `verdict` (`ACCEPTED`/`REJECTED`), `module_hash` (accepted only), `report{module_hash,policy_hash,accepted,checks,syntax_valid,type_valid,control_flow_valid,effect_valid,capability_valid,resource_valid,diagnostics[{code,function,block,instruction,opcode,message}]}` |
| `run` | `status`, `succeeded`, `fuel_used`, `memory_peak`, `outputs[{type,value}]`, `emitted`, `evidence_digest`, `evidence`, `events[...]`, optional `evidence_signer`/`evidence_signature` |
| `prove` | `function`, `property`, `verdict` (`PROVED`/`REFUTED`/`UNKNOWN`), `method`, `digest`, `record`, optional `counterexample{inputs,status,outputs}`, `reason`, or `smt` with `--smt` |
| `wasm` | `output`, `function`, `size`, `diagnostic_only: true` |
| `capsule build` | `output`, `size`, `capsule_id`, `modules`, `requests`, `evidence` |
| `capsule inspect` | `capsule_id`, `size`, `modules[{name,module_id,version,module_hash,bytes}]`, `requests[{capability_id,resource_id,operation,scope,justification}]`, `evidence[{kind,signer,digest,payload}]` |
| `registry add` | `module_hash`, `name`, `new`, `sequence`, `accepted` |
| `registry list` | `modules[{name,module_id,version,module_hash,declared_effects,intent_id,revoked,revoke_reason}]`, `records[{sequence,purpose,accepted,module_hash,policy_hash,digest_ok}]` |
| `registry instantiate` | `module_hash`, `verdict`, `checks` |
| `registry revoke` | `revoked`, `reason` |
| `policy hash` | `policy_hash`, `allowed_effects` (16 hex digits), `effect_names`, `max_fuel`, `max_memory`, `capabilities[{capability_id,resource_id,operation,scope,quota,expiry,delegation_policy,revocation_id}]` |
| `policy sign` | `output`, `size`, `policy_hash`, `signer_id`, `algorithm`, `signature` (128 hex), `verifying_key` (64 hex), `policy{...}` |
| `policy inspect` | `size`, `policy_hash`, `signer_id`, `algorithm`, `signature`, `policy{...}` |
| `policy verify` | `valid` (`true` on exit 0), `policy_hash`, `signer_id`, `key_checked`, `hash_checked`; a failed check exits 1 with `ok=false`, `data=null` and the reason in `error` |
| `version` | `cli_version`, `format_version`, `abi_version` |

`policy hash/sign/inspect/verify` envelope `command` values are
`"policy hash"`, `"policy sign"`, `"policy inspect"` and `"policy verify"`.
Policy-taking commands accept `--policy-bundle <file>` with
`--policy-key`/`--policy-hash`/`--policy-signer`; their `data` shape is
unchanged (the loaded policy's `policy_hash` appears in the usual report or
evidence fields).

Value encoding in `run` outputs and `prove` counterexamples:
`{"type":"u64","value":"<decimal string>"}` (strings avoid JSON number
precision loss), `{"type":"bool","value":true}`, `{"type":"bytes","length":N,
"hex":"..."}`, `{"type":"hash256","value":"<64 hex>"}`, `{"type":"unit",
"value":null}`.

`run` events are objects with an `event` tag:
`function_entered{function,depth}`, `function_returned{function,depth,outputs}`,
`capability_requested{capability,operation}`, `trap_raised{code}`,
`finished{status,fuel_consumed,memory_peak}`.

## 2. Library execution events

```rust
use lbm_interpreter::{EventSink, ExecutionEvent, execute_with_events};
use lbm_runtime::Runtime;

let runtime = Runtime::new(ExecutionConfig::default());
let mut events: Vec<ExecutionEvent> = Vec::new();
let outcome = runtime.run_with_events(&verified, &mut host, &mut events)?;
```

* `Runtime::run_with_events`, `run_with_inputs_and_events`,
  `run_function_with_events` and `lbm_interpreter::execute_with_events`
  deliver events to any `&mut dyn EventSink`.
* `Vec<ExecutionEvent>` itself implements `EventSink`; `NoopEventSink` is used
  by the existing `run*`/`execute` functions so text/CLI paths pay nothing.
* `FunctionEntered`/`FunctionReturned` bracket every frame (including `CALL`
  frames, with `depth`); `CapabilityRequested` fires after lifecycle, quota
  and output-limit checks pass and immediately before the host is invoked;
  `TrapRaised` is reported once at the top level for overflow, division by
  zero, loop-bound and explicit traps; `Finished` is always the last event.
* Events are descriptive: they cannot change the result, fuel accounting or
  authority, and a panicking sink panics the caller (write defensive sinks).

## 3. Diagnostics

`docs/specification/DIAGNOSTICS-0.1.md` is the reference for every
`DiagCode`; `DiagCode::ALL` lists them programmatically and the coverage test
fails if a code is undocumented. Runtime termination reasons
(`RETURNED`, `TRAPPED(code)`, `FUEL_EXHAUSTED`, ...) are statuses, not
diagnostics.
