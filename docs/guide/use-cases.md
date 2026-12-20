# Use cases — what you can actually do with LBM

This is a task-oriented tour: every scenario gives you a **starting point**, a
**command**, and the **result you will see**. Commands assume you are in the
repository root and have built the workspace once (`cargo build --workspace`).
Replace `cargo run -q -p lbm-cli --` with `lbm` if you have the binary on your
`PATH`.

For authoring the `.plan.json` files themselves, see
[authoring-programs.md](authoring-programs.md). For the JSON output shape, see
[observability.md](observability.md).

---

## 1. Program author — write a program and immediately run it

Describe logic in a declarative plan, build it to a canonical `.lbm`, verify,
and run — no binary editing required.

```sh
cargo run -q -p lbm-cli -- plan build examples/plans/arithmetic.plan.json -o /tmp/arith.lbm
cargo run -q -p lbm-cli -- verify /tmp/arith.lbm
cargo run -q -p lbm-cli -- run /tmp/arith.lbm
# status: RETURNED · output[0]: u64(2097152)
```

Functions, typed inputs and loops work too:

```sh
cargo run -q -p lbm-cli -- build branch -o /tmp/branch.lbm
cargo run -q -p lbm-cli -- run /tmp/branch.lbm --input u64:3        # output[0]: u64(6)

cargo run -q -p lbm-cli -- plan build examples/plans/sum_with_helper.plan.json -o /tmp/sum.lbm
cargo run -q -p lbm-cli -- run /tmp/sum.lbm --input u64:4           # output[0]: u64(10)
cargo run -q -p lbm-cli -- run /tmp/sum.lbm --function 1 --input u64:40 --input u64:2
```

**Try changing one number:** set `"max_iterations": 8` → `9` in
`sum_with_helper.plan.json`, rebuild, and run with `--input u64:8`. Before the
change you get `TRAPPED(4)` (`LOOP_BOUND`); after it you get `RETURNED` with
`u64(36)`. This is the fastest way to feel the verify→run loop.

## 2. Platform security owner — run a file-reading program without granting it the world

A module only *claims* it needs `FILE_READ`. The host decides whether to grant
it, with a logical clock and revocation.

```sh
cargo run -q -p lbm-cli -- build file-digest -o /tmp/file-digest.lbm
# no policy -> rejected; the module cannot self-authorize
cargo run -q -p lbm-cli -- verify /tmp/file-digest.lbm --example-policy file-digest
cargo run -q -p lbm-cli -- run /tmp/file-digest.lbm --example-policy file-digest
```

With a timed capability (run from a directory containing `example.txt`):

```sh
cargo run -q -p lbm-cli -- plan build examples/plans/timed_digest.plan.json -o /tmp/timed.lbm
cargo run -q -p lbm-cli -- run /tmp/timed.lbm --allow-effects FS_READ \
  --allow-capability FILE_READ:rev-example --now 99        # RETURNED
# --now 100, or omitting --now, or --revoke rev-example:
#   -> CAPABILITY_EXPIRED / CAPABILITY_REVOKED, before the host is invoked
```

Capability expiry and revocation are checked at call time, before quota is
charged or the host runs. Omitting the clock makes a timed grant fail closed.

## 3. Policy administrator — sign, distribute and pin a permission policy

Keep permissions out of the program; sign a policy bundle and pin its hash so
only the exact approved policy is accepted.

```sh
cargo run -q -p lbm-cli -- policy hash --example-policy file-digest
cargo run -q -p lbm-cli -- policy sign /tmp/policy.bin --example-policy file-digest \
  --key $(printf '11%.0s' {1..32})
cargo run -q -p lbm-cli -- policy inspect /tmp/policy.bin
cargo run -q -p lbm-cli -- policy verify /tmp/policy.bin \
  --key <64-hex-verifying-key> --hash <64-hex-policy-hash>
cargo run -q -p lbm-cli -- run /tmp/file-digest.lbm \
  --policy-bundle /tmp/policy.bin --policy-key <64-hex-verifying-key>
```

Tampering with the bundle, a hash mismatch, or a rotated-out key is rejected.
A signature proves distribution origin and integrity — the receiver's verifier
still makes the final decision. Runbooks:
[POLICY.md](../operations/POLICY.md), [KEY-MANAGEMENT.md](../operations/KEY-MANAGEMENT.md).

## 4. QA / audit — prove properties before running

Check arithmetic can't overflow, can't divide by zero, or returns a known
value — without exhaustive execution.

```sh
cargo run -q -p lbm-cli -- prove /tmp/arith.lbm --function 0 --property no-overflow
cargo run -q -p lbm-cli -- prove /tmp/arith.lbm --function 0 --property returns:2097152
cargo run -q -p lbm-cli -- prove /tmp/arith.lbm --function 0 --property no-overflow \
  --record /tmp/proof.json
cargo run -q -p lbm-cli -- prove /tmp/arith.lbm --function 0 --property no-overflow --smt
```

`--record` writes a re-checkable proof record; `--smt` emits the SMT-LIB2
script instead of running the built-in engines. Proofs are descriptive — they
never change a verification verdict.

## 5. Integrator / supply chain — package and verify origin

Bundle modules and requests into an SCP capsule; the receiver re-parses and
re-verifies every module under its own policy.

```sh
cargo run -q -p lbm-cli -- capsule build /tmp/bundle.scp arithmetic=/tmp/arith.lbm
cargo run -q -p lbm-cli -- capsule inspect /tmp/bundle.scp
```

Requests in a capsule are never grants, evidence never affects the verdict,
and signatures prove origin/integrity only. Freshness, replay and multi-key
trust-store rotation are available in the Rust SDK (`lbm-scp`, ADR-012).

## 6. Platform operator — a local, crash-safe module registry

Store verified modules by content hash, keep an audit trail, revoke, and
re-verify on instantiation.

```sh
cargo run -q -p lbm-cli -- registry add /tmp/lbm-registry /tmp/arith.lbm --name arithmetic
cargo run -q -p lbm-cli -- registry list /tmp/lbm-registry
cargo run -q -p lbm-cli -- registry instantiate /tmp/lbm-registry <module-hash>
cargo run -q -p lbm-cli -- registry revoke /tmp/lbm-registry <module-hash> "superseded"
```

Writes are atomic (temp → fsync → rename), take a writer lock, and re-check
object integrity on load; rejected attempts stay in the audit log. For a
multi-client authenticated service, see `lbm-registry-server`
([REGISTRY-SERVICE.md](../operations/REGISTRY-SERVICE.md)).

## 7. Automation / CI — machine-readable output and event streams

Every command has a stable JSON envelope, so pipelines and SDKs can consume
results without parsing human text.

```sh
cargo run -q -p lbm-cli -- verify /tmp/arith.lbm --json
# {"schema":"lbm-cli/1","command":"verify","ok":true,"data":{...},"error":null}
cargo run -q -p lbm-cli -- run /tmp/arith.lbm --json
```

`run --json` includes typed outputs, evidence digest and an execution event
list (`function_entered`, `function_returned`, `capability_requested`,
`trap_raised`, `finished`). Errors keep the envelope and the original exit
code (`0` success, `1` rejected/trapped, `2` usage). In Rust, embed the
verifier/runtime/proof/SCP/registry directly via `lbm-sdk` and observe events
with an `EventSink`.

## 8. AI agent — call LBM over MCP

Agents can discover and call the four core tools through a Model Context
Protocol server, without shelling out to a text CLI.

```sh
cargo build -p lbm-cli -p lbm-mcp
LBM_BIN="$PWD/target/debug/lbm" ./target/debug/lbm-mcp   # newline-delimited JSON-RPC on stdio
```

Tools: `lbm_build`, `lbm_verify`, `lbm_run`, `lbm_prove`. Each returns the
verbatim `lbm-cli/1` envelope as MCP content; `isError` mirrors the CLI exit
code. The server grants no authority — policy and budgets stay host-side.
Client config and the security model: [MCP-SERVER.md](../operations/MCP-SERVER.md).

For the full commit-zone story — an injected repo note produces an untrusted
plan, the verifier rejects it before any host call, and a benign plan leaves
signed evidence — run `./scripts/commit-zone-demo.sh`. The demo also runs a
200-case injection corpus covering exfiltration, network, persistence, signing,
budget bombs and self-granted authority. See
[commit-zone-demo.md](commit-zone-demo.md) and
[RED-TEAM-CORPUS.md](../security/RED-TEAM-CORPUS.md).

---

## What LBM is not

* A general-purpose runtime or app platform — it is a protocol for verifiable,
  bounded, host-controlled programs.
* A way for AI to grant itself permissions — the host holds all authority.
* Production-ready without the outstanding waivers: an independent security
  review and a 72-hour fuzz campaign remain open (ADR-020, ADR-023).

See [README](../../README.md) for the full picture and
[ROADMAP-production.md](../ROADMAP-production.md) for the precise status.
