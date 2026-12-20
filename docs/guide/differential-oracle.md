# Stage 1 differential oracle

`lbm-differential` is the reproducible Stage 1 oracle from
[production-validation.md](production-validation.md). It generates a
deterministic corpus of pure `u64` `ProgramPlan` candidates, pushes each one
through the real plan → canonical → verify pipeline, and cross-checks three
independent execution paths:

| Engine | Implementation | What it proves |
| --- | --- | --- |
| Native | `checked_add/sub/mul/div` over the generated operations, with no LBM runtime code | An independent semantics of the same arithmetic/trap contract |
| Interpreter | `lbm-interpreter` on the `VerifiedModule` | The reference runtime agrees with the independent native model |
| WASM | `lbm-wasm` `emit_wasm` executed by Node.js `WebAssembly` | The numeric backend agrees with both |

It also asserts the Stage 1 invariants on every case:

* **canonical encoding uniqueness** — `canonicalize(parse(bytes)) == bytes`;
* **module-hash stability** — the hash survives the parse/canonicalize round trip;
* **verdict determinism** — verifying the same `(module, policy)` twice yields
  identical module and policy hashes.

## Run

```sh
cargo run -p lbm-differential -- --cases 10000 --seed 0x4c424d31 \
  --out target/differential
```

Options:

* `--cases N` — number of generated cases (default `10000`).
* `--seed N` — decimal or `0x` hex PRNG seed (default `0x4c424d31`). Same seed
  and count reproduce the same corpus.
* `--out DIR` — write `corpus.jsonl` and `report.json` under `DIR`.
* `--no-wasm` — skip the Node.js cross-check (useful where Node is absent).

The command exits non-zero if any divergence or invariant failure is found.

## Corpus shape

Every line of `corpus.jsonl` is one record:

```json
{"id":"case-4c424d31-00000","plan":{...},"inputs":[123,456],"expected":{"kind":"value","value":789},"adversarial":false}
```

Cases whose index is a multiple of seven are **adversarial**: they include
boundary constants (`0`, `1`, `u64::MAX`, `1 << 63`, …), forced zero divisors,
and overflow-prone multiplication. They are synthetic; they are **not**
sanitized agent traffic. A production corpus from real agent traffic remains a
separate Stage 1 exit criterion and is not claimed here.

`report.json` follows the `lbm-differential-oracle/1` schema and records:

* `counts` — generated/verified cases, interpreter and WASM comparisons,
  adversarial and trapped case counts;
* `invariants` — the three invariant flags and a failure count;
* `divergences` — engine, case id, inputs, expected and observed labels
  (capped at 100 records; `divergence_total` is exact);
* `toolchain` — Rust/Node/verifier versions;
* `pass` — true only when divergences and invariant failures are both zero.

## Interpreting a divergence

1. Reproduce with the exact `--seed` and `--cases` from the report.
2. Find the case in `corpus.jsonl` by id; inspect `plan`, `inputs`, `expected`.
3. Re-run the single case with `lbm plan build`, `lbm verify`, `lbm run --json`
   to confirm the interpreter observation.
4. If the WASM backend diverges, dump the emitted module with `emit_wasm` and
   reduce the plan to the smallest arithmetic tree that still diverges.
5. A divergence is a release-blocking bug until triaged; do not relax the
   oracle to make it pass.

Note: 64-bit inputs are serialized as decimal strings in the Node batch
manifest. Passing them as JSON numbers would silently lose precision above
2^53 and produce false divergences.

## What this does not cover

* No real agent traffic; the corpus is synthetic and adversarial only.
* No capability, hash, bytes, `CALL`, or loop-bound plans — the WASM backend
  intentionally covers the pure numeric fragment only.
* No WASM engine other than Node.js.
* This is Stage 1 evidence, not the Stage 0 external review or the 72-hour
  fuzz campaign gate (ADR-020/ADR-023 remain waived).

See also: [production-validation.md](production-validation.md),
[FUZZ-CAMPAIGN.md](../security/FUZZ-CAMPAIGN.md),
[MCP-SERVER.md](../operations/MCP-SERVER.md).
