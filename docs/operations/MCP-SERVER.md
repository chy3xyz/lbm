# MCP Server — agent-facing LBM tools

Status: implemented (ADR-026). Code: `crates/lbm-mcp/src/lib.rs`,
`crates/lbm-mcp/src/main.rs`. Tests: `crates/lbm-mcp/tests/protocol.rs`.

`lbm-mcp` is a Model Context Protocol server that lets an AI agent call LBM
through four tools. It speaks JSON-RPC 2.0 over **newline-delimited stdio**:
one JSON request per line in, one JSON response per line out. Notifications
(requests without an `id`) produce no response.

## Start the server

```sh
cargo build -p lbm-cli -p lbm-mcp
# Recommended: pin the exact CLI binary the server will spawn.
export LBM_BIN="$PWD/target/debug/lbm"
./target/debug/lbm-mcp
```

Binary discovery order: `LBM_BIN` → sibling `lbm` next to the running
`lbm-mcp` executable → `lbm` on `PATH`. Always pin `LBM_BIN` in production so
an agent cannot be pointed at a different binary.

## Client configuration

Claude Desktop / WorkBuddy / any MCP client (`claude_desktop_config.json` or
equivalent):

```json
{
  "mcpServers": {
    "lbm": {
      "command": "/absolute/path/to/lbm/target/debug/lbm-mcp",
      "env": { "LBM_BIN": "/absolute/path/to/lbm/target/debug/lbm" }
    }
  }
}
```

Use absolute paths. The server itself needs no network access.

## Handshake

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"agent","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
```

`initialize` returns protocol version `2024-11-05`, server name `lbm-mcp`, and
`capabilities.tools`. `ping` returns `{}`. Unknown methods return JSON-RPC
error `-32601`; invalid JSON returns `-32700`; non-object requests return
`-32600`.

## Tools

| Tool | Required | Maps to | Notes |
|------|----------|---------|-------|
| `lbm_build` | `plan` **or** `example` | `lbm plan build` / `lbm build` | optional `output`, `mode` (`ir`/`binary`), `goal`, `max_fuel`, `max_memory` |
| `lbm_verify` | `module` | `lbm verify` | optional `max_fuel`, `max_memory` and host policy fields |
| `lbm_run` | `module` | `lbm run` | optional `function`, `inputs[]`, `now`, `revoke[]`, `fuel`, `memory`, `timeout_ms`, `evidence_key`, `evidence_signer` and host policy fields |
| `lbm_prove` | `module`, `function`, `property` | `lbm prove` | optional `max_u64`, `smt`, `record` and host policy fields |

Host policy fields shared by verify/run/prove: `example_policy`,
`allow_effects[]`, `allow_capability[]`, `policy_bundle`, `policy_key`,
`policy_hash`, `policy_signer`. Input values for `run` use the CLI syntax
(`u64:<n>`, `bool:<true|false>`, `bytes:<text>`, `bytes:hex:<hex>`,
`hash256:<64 hex>`). Properties: `no-trap`, `no-overflow`, `no-div`,
`returns:<u64,...>`.

### Example call

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lbm_run","arguments":{"module":"/tmp/arithmetic.lbm"}}}
```

Response is a standard MCP tool result:

```json
{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"{\"schema\":\"lbm-cli/1\",\"command\":\"run\",\"ok\":true,\"data\":{...},\"error\":null}"}],"isError":false}}
```

The `text` is the **verbatim `lbm-cli/1` envelope** from the CLI. Agents should
parse it as JSON and inspect `ok`, `data` and `error`. `isError` mirrors the
CLI exit code: `false` for exit 0, `true` for exit 1 (rejected / trapped /
refuted) or 2 (usage). A verifier rejection or a refuted proof is therefore a
normal, inspectable result, not a transport error.

## Security model

- The server is a local tool adapter, not an authority. It never signs policy,
  never grants a capability, and cannot bypass verification: the spawned CLI
  applies the same `VerifyPolicy`, budgets, clock and revocation rules as a
  terminal invocation.
- An agent's tool arguments are host policy *inputs*, not self-grants. The
  process that launches the MCP server chooses which policy fields and file
  paths to expose; deploy behind a trusted host and configure least privilege.
- Only the four tools above are exposed. Unknown tools return `isError: true`
  with an explanatory message.
- Pin `LBM_BIN`. The server adds no third-party dependencies and does not
  change the module format or ABI.

## Troubleshooting

- **No response to a request** — the line lacked an `id` (treated as a
  notification) or was empty.
- **`isError: true` with envelope `ok: true`** — should not happen; it means
  the CLI exited non-zero after emitting a success envelope. Check `LBM_BIN`.
- **`failed to spawn ...` in text** — `LBM_BIN` points to a missing binary;
  set it to the built `lbm` path.
