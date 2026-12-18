# ADR-008: Capability lifecycle enforcement at call time (expiry and revocation)

* Status: accepted
* Date: 2026-12-18
* Scope: `lbm-capability`, `lbm-interpreter`, `lbm-cli`
* Related: `docs/specification/EFFECT-0.1.md`, `docs/architecture/execution-model.md`,
  `docs/architecture/trust-model.md`, `docs/ROADMAP-production.md` (P0-1)

## Context

`EFFECT-0.1.md` already defined grants with `expiry` and `revocation_id`, and
`grant_covers` ensured a module grant cannot extend its parent's expiry or drop
its parent's revocation id. But both fields were only *data*: the interpreter
checked only `quota` (and the static verifier checked coverage), so an expired
or revoked grant still reached `CapabilityHost::invoke` at runtime. The effect
spec itself recorded "no active revocation service; a host may consult its own
registry before invoking".

For production use the runtime must enforce the lifecycle it advertises, while
keeping the core guarantee unchanged: the interpreter cannot invent time or
revocation state, so both must come from the host.

## Decision

1. **Host-provided lifecycle hooks.** `CapabilityHost` gains two methods with
   defaults that preserve the 0.1 behaviour of hosts that do not implement
   lifecycle management:

   ```rust
   fn now(&self) -> Option<u64> { None }          // logical clock
   fn is_revoked(&self, revocation_id: &str) -> bool { false }
   ```

   `None` means "this host has no clock". Hooks are consulted before every
   `CAP.CALL`; they never mutate the interpreter state.

2. **Pure classifier in `lbm-capability`.** `grant_state(grant, now, is_revoked)`
   returns `GrantState::{Active, Expired, Revoked}`:

   * `expiry == 0` never expires (with or without a clock);
   * a timed grant (`expiry != 0`) is `Expired` when the host has no clock
     (`None`) or when `now >= expiry` — **fail closed**, because a host that
     cannot tell the time cannot honor a deadline;
   * a non-empty `revocation_id` is `Revoked` when `is_revoked` reports it; an
     empty id is never queried;
   * expiry is reported before revocation when both apply.

3. **Interpreter enforcement order.** For `CAP.CALL`, the interpreter now:
   resolves the grant, classifies it with the host hooks, refuses
   `Expired` / `Revoked` with new statuses `CapabilityExpired`
   (`CAPABILITY_EXPIRED`) / `CapabilityRevoked` (`CAPABILITY_REVOKED`), and
   only then charges quota and calls the host. A refused call consumes no
   capability quota and never reaches `invoke`; fuel already charged for the
   instruction remains consumed.

4. **Reference hosts and CLI.** `LocalHost` gains `with_clock(now)` and
   `with_revoked(id)` builders (defaults: no clock, nothing revoked).
   `lbm run` accepts `--now N` and repeatable `--revoke <revocation-id>`;
   malformed or empty values are usage errors (exit 2). `verify`, `prove` and
   `wasm` remain static and take no lifecycle flags.

5. **Nothing changes statically.** `grant_covers`, the verifier checks and the
   canonical/wire format are untouched. `delegation_policy` stays opaque data
   (spec §6). No new dependencies, no binary layout change.

## Consequences

* Untimed grants (`expiry == 0`) behave exactly as before, with or without a
  clock, so existing examples, fixtures and tests are unaffected.
* A timed grant now needs a host that answers `now()`. The default
  `LocalHost::new(root)` and `DenyAllHost` have no clock, so timed grants fail
  closed as `CAPABILITY_EXPIRED` until the host supplies one.
* Determinism is preserved: for a fixed module, inputs, policy and host
  behaviour (including clock and revocation answers), results are identical.
  Hosts that wire `now()` to a wall clock accept that their lifecycle decisions
  are environment-dependent by construction; the interpreter never reads a
  wall clock for expiry.
* Revocation is pulled from the host per call, so a host can flip a
  revocation id between runs without re-verifying the module; static coverage
  still guarantees the module only asked for grants its policy covers.
* CLI behaviour is testable end to end: `--now 99` runs a grant with
  `expiry 100`, `--now 100` or no `--now` yields `CAPABILITY_EXPIRED`, and
  `--revoke <id>` yields `CAPABILITY_REVOKED`.

## Alternatives considered

* **Enforce expiry inside the verifier** — rejected: the verifier is static
  and has no trusted clock; making it time-dependent would make verification
  non-deterministic and break `VerifiedModule` policy-hash stability.
* **Read `SystemTime` in the interpreter** — rejected: violates execution
  determinism and hides host policy inside the runtime.
* **Treat a missing clock as "never expires"** — rejected: a host that forgets
  to configure a clock would silently honor timed grants forever; failing
  closed surfaces the misconfiguration as `CAPABILITY_EXPIRED`.
* **Fold expiry/revocation into `CapabilityDenied`** — rejected: hosts,
  operators and tests need to distinguish quota/host refusals from lifecycle
  refusals; distinct statuses cost two enum variants and keep the existing
  denial semantics intact.
* **Re-check delegation chains at runtime** — rejected for now: module grants
  are already statically covered by host policy (`grant_covers`), and
  `delegation_policy` is documented as opaque data; a token-based delegation
  service remains a P2 roadmap item.
