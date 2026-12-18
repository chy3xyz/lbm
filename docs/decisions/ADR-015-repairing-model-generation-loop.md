# ADR-015: Bounded validate-and-repair model generation loop

Status: accepted (P1-1)

## Context

Plan generation started with deterministic rule/plan models (`RuleModel`,
`PlanModel`) and a single provider trait `IntentModel` that proposed a plan
once. P1-1 identified the gap: no provider-agnostic retry loop, no feedback of
validation failures to the provider, no bounded cost/time caps and no
adversarial plan corpus. The workspace forbids new third-party dependencies,
so an in-tree HTTP client for a specific vendor is not an option.

## Decision

**Generation is a bounded validate-and-repair loop over a provider-agnostic
trait, with a JSON-Lines sidecar bridge for real models.**

1. `RepairingIntentModel::propose(&mut self, intent, policy, feedback) ->
   Result<String, GeneratorError>` is the provider boundary. `feedback`
   carries every `Rejection { attempt, stage, messages }` from earlier
   attempts (oldest first) so a model can revise instead of starting blind.
2. `generate_with_repair(model, intent, generation_policy, validation_policy,
   max_attempts)` runs each candidate through the same pipeline as any
   untrusted plan: parse (`ProgramPlan::from_json`) → lower (`lower_plan`) →
   generation policy → canonicalize → verify under the receiver's
   `VerifyPolicy`. The first candidate that passes all stages is returned as
   `GeneratedProgram { plan, module, attempts, rejections }`.
3. Attempts are bounded by `max_attempts` (default `DEFAULT_MAX_ATTEMPTS = 3`,
   at least 1). Provider errors end the session immediately
   (`GeneratorError::ModelUnavailable`). Exhaustion returns
   `GeneratorError::RepairExhausted { attempts, last, rejections }` with the
   full stage-tagged history.
4. Two in-tree adapters exist: `IntentModelAdapter<M>` wraps any existing
   `IntentModel` with a no-op feedback channel, and `JsonLinesModel<R:
   BufRead>` reads one compact-JSON plan per line from a sidecar process or
   file. A real network/HTTP model is a separate crate or binary implementing
   `RepairingIntentModel`; the core workspace carries no network dependency.
5. The tests in `tests/suite/tests/model_repair.rs` include an adversarial
   corpus: malformed JSON, well-formed plans with bad references, plans that
   exceed the generation policy, plans that fail canonicalization and plans
   rejected by the verifier (undeclared effects, invalid call shapes). Each
   case asserts the stage at which it is rejected and that the loop is
   bounded and reports its history.

## Trust boundary

The repair loop is a *development-time* tool. A generated plan becomes a
module only after the same canonicalization and verification as an uploaded
module, under the caller's policy. Nothing in the loop bypasses `verify` or
trusts model output; rejections are diagnostics, not authority.

## Consequences

* Providers are pluggable without touching the workspace dependency graph; an
  external HTTP bridge is an ordinary process speaking JSON Lines.
* Cost and time caps are enforced structurally by attempt count plus the
  provider's own transport limits (reported via `ModelUnavailable`); adding a
  wall-clock cap to the loop itself would reintroduce non-determinism and is
  deferred to a caller-level timeout.
* Generation reports rejections rather than "fixing" plans silently, so
  audit trails show exactly which stage refused a candidate.
