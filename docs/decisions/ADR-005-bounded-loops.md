# ADR-005: Bounded loops via an explicit `LOOP.BOUND` marker (0.1.1 extension)

* Status: accepted
* Date: 2026-12-17
* Scope: `lbm-opcode`, `lbm-verifier`, `lbm-interpreter`, `lbm-resource`, `lbm-core`
* Supplements: `docs/specification/{OPCODE,BSIR,VERIFIER,RESOURCE}-0.1.md`

## Context

The draft 0.1 documents say "no loops": the verifier rejects every DFS back
edge with `UNBOUNDED_LOOP`. That guarantees termination by construction but
makes the IR unable to express even trivial accumulation, and the draft left
the wire format open for loop forms. Changing the binary layout (new section
or instruction encoding) would invalidate the pinned fixtures and break the
frozen header/TLV layout. A loop construct is also a security-sensitive
feature: an AI-written program must not be able to obtain an unbounded loop
just by emitting a back edge.

## Decision

Add a **registered, non-terminator control opcode** `LOOP.BOUND = 0x0305`
(Category Control, `ImmediateKind::U64`, no operands, no result, `PURE`,
`constant 1` cost, deterministic). No binary layout change is needed: the
fixed-size instruction encoding already carries an opcode and a u64 immediate.

Rules:

1. A block that wants to be a loop header must contain **exactly one**
   `LOOP.BOUND`, and it must be the **first instruction** of the block, with a
   **non-zero** `u64` immediate. Violations produce
   `DiagCode::InvalidLoopBound` (`INVALID_LOOP_BOUND`).
2. A DFS back edge is accepted only if its target block declares a legal
   `LOOP.BOUND`; otherwise the existing `UNBOUNDED_LOOP` diagnostic is raised.
3. At runtime the interpreter counts entries into each `LOOP.BOUND` header
   (including the initial entry and every jump into it). When a count exceeds
   the declared bound the execution ends with
   `ExecutionStatus::Trapped(TrapCode(4))` (`trap::LOOP_BOUND`). Traps are
   sticky outcomes recorded in evidence like overflow/division traps.
4. `LOOP.BOUND` itself costs one fuel unit per execution like other constant
   opcodes; fuel metering is unchanged.
5. Static resource estimation stays a **sound upper bound**: base per-block
   estimate is multiplied (checked) by the product of all `LOOP.BOUND` values
   in the function (`loop_iteration_multiplier`), and static constant-payload
   accounting is multiplied by the same factor. Overflow yields "no bound"
   (`STATIC_FUEL_EXCEEDED`). Verification also rejects the module if the
   multiplied bound exceeds the module/policy budget.

## Consequences

* Fixtures and existing modules are unchanged: no `LOOP.BOUND` means the old
  acyclic behaviour, and existing hashes stay pinned.
* Loop headers without a bound remain rejected exactly as in 0.1.0; the
  extension is opt-in per loop.
* The bound is a declared, verifier-checked execution limit, **not** a
  termination proof: a loop may still exit early or trap, but it can never
  perform more header entries than declared.
* `lbm-wasm` mirrors the same visit counting with a per-header counter local;
  `lbm-proof` bounded enumeration runs the real interpreter and therefore
  includes `LOOP_BOUND` traps, while the interval and SMT engines remain
  acyclic-only (they report `Unsupported` on cycles).
* `lbm-generator`'s rule model emits a bounded `sum` plan to exercise the
  extension (`loop`/`sum` intents).

## Alternatives considered

* **Keep loops forbidden** — rejected: no way to express elementary
  accumulation without unrolling in the generator, and the limit was an
  explicit "0.1 only" placeholder.
* **New `LOOP` section or a dedicated terminator encoding** — rejected: breaks
  the frozen binary layout and fixture hashes.
* **Runtime-only iteration cap** — rejected: the static bound is needed for
  the verifier's resource guarantee and must be visible in BSIR/bytes.
* **Proving termination semantically (ranking functions)** — out of scope for
  this stage; a declared count bound is simple, decidable and enforced.
