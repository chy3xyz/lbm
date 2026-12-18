# ADR-026: MCP stdio interface for AI agents

Status: accepted

## Context

LBM is designed for AI-generated programs, but agents could only reach it
through the `lbm` CLI or by embedding a Rust SDK. Agent runtimes (Claude
Desktop, WorkBuddy, generic MCP clients) speak the Model Context Protocol;
without an MCP server an agent must shell out to a CLI and parse human-oriented
text, which is brittle and duplicates tool descriptions in every integration.

Any agent-facing interface must not weaken the core principle: an agent can
create programs but cannot decide its own permissions. The interface must not
grant authority, smuggle in policy flags the host did not approve, or bypass
verification. It must also add no third-party dependencies and must not change
the module format or ABI.

## Decision

Add a new crate `lbm-mcp` exposing a Model Context Protocol server over
newline-delimited JSON-RPC 2.0 on stdin/stdout. It advertises four tools:

| Tool | CLI command it invokes |
|------|------------------------|
| `lbm_build` | `lbm build <example>` or `lbm plan build <plan.json>` |
| `lbm_verify` | `lbm verify <module.lbm>` |
| `lbm_run` | `lbm run <module.lbm>` |
| `lbm_prove` | `lbm prove <module.lbm>` |

The server is a thin adapter: it maps tool arguments to argv, spawns the real
`lbm` binary, and returns the child's `lbm-cli/1` JSON envelope verbatim as the
MCP text content. No command, verification, execution or policy logic is
duplicated. `isError` mirrors the CLI exit code (`0` → `false`, otherwise
`true`), so a verifier rejection, runtime trap or refuted proof is surfaced as
an agent-visible result rather than a transport failure.

Consequences for authority:

- Tools accept the same host policy inputs as the CLI (`example_policy`,
  `allow_effects`, `allow_capability`, `policy_bundle`/`key`/`hash`/`signer`).
  The host that launches the MCP server still decides which of these are
  reachable; the server grants nothing by itself.
- Budget, clock, revocation and evidence flags map one-to-one to the CLI and
  remain under host control. Prompt input from an agent cannot self-issue a
  capability: every grant is checked by the verifier and runtime as usual.
- The child binary is discovered via `LBM_BIN`, then as a sibling of the
  server executable, then on `PATH`. Deployments should pin `LBM_BIN` to a
  known binary.

Scope boundaries:

- No new third-party dependencies: only `serde_json` (already a workspace
  dependency) is used; the transport is hand-written with `std`.
- No module format, ABI, opcode or signature change.
- No in-process embedding of verifier/runtime: the CLI remains the single
  authority path, so MCP and terminal behavior cannot drift.
- The server does not implement resource/prompt subscriptions, sampling, or
  MCP authorization; it is a local tool server intended to be launched by a
  trusted host process.

## Consequences

AI agents can discover and call LBM through any MCP client with a one-line
server config, while all safety decisions stay in the existing verifier,
runtime and host policy. The trade-off is one process spawn per tool call and
text content that is the CLI envelope rather than a bespoke MCP schema; both
are acceptable for a local reference tool and keep the trusted computing base
unchanged. Tests cover the protocol logic with an injectable runner and the
full round trip with the real binary.
