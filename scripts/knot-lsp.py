#!/usr/bin/env python3
"""Minimal Language Server Protocol (LSP 3.17) bridge for KnotLang.

The server is a thin, stdlib-only client of the `knot` CLI: diagnostics come
from `knot check --json`, formatting from `knot fmt --json`, hover descriptions
from `knot explain --json`, and completions from the language keywords plus the
curated `stdlib/knotlang/` catalog. It never bypasses the compiler or verifier.

Usage:
    python3 scripts/knot-lsp.py --stdio [--target lbm01|lbm02-sc]
    python3 scripts/knot-lsp.py --self-test
"""

from __future__ import annotations

import argparse
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_KNOT_CANDIDATES = ("knot.exe", "knot")

KEYWORDS = [
    "module", "import", "effect", "budget", "fuel", "memory", "timeout",
    "input", "output", "capcalls", "material", "symbol", "meaning", "harmony",
    "property", "state", "representation", "source", "intent", "scope",
    "priority", "authority", "evidence", "mapping", "condition", "provenance",
    "authorized_by", "require_runtime_check", "capability",
    "pub", "private", "fn", "let", "if", "else", "return", "match",
    "struct", "enum", "type", "cap", "true", "false",
]
BUILTINS = [
    "case_of", "payload_of", "array_set", "min", "max", "clamp", "abs_diff",
    "select", "both", "either", "negate", "option_unwrap_or", "option_is_some",
    "result_unwrap_or", "result_is_ok", "sum2", "sum4", "get_or", "set2",
]
TYPES = ["u64", "bool", "unit", "bytes", "hash256", "Option", "Result"]
LOCATION_RE = re.compile(r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+)$")
WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def locate_knot() -> pathlib.Path:
    for profile in ("debug", "release"):
        for name in DEFAULT_KNOT_CANDIDATES:
            candidate = ROOT / "target" / profile / name
            if candidate.is_file():
                return candidate
    fallback = "knot.exe" if os.name == "nt" else "knot"
    return ROOT / "target" / "debug" / fallback


def read_frame(stream: io.BufferedIOBase) -> dict | None:
    """Read one LSP Content-Length framed JSON message; return None on EOF."""
    headers: dict[str, str] = {}
    while True:
        line = stream.readline()
        if not line:
            return None
        if line in (b"\r\n", b"\n"):
            break
        if b":" not in line:
            raise ValueError("malformed LSP header")
        key, value = line.decode("ascii").split(":", 1)
        headers[key.strip().lower()] = value.strip()
    if "content-length" not in headers:
        raise ValueError("missing Content-Length header")
    length = int(headers["content-length"])
    if length < 0 or length > 8 * 1024 * 1024:
        raise ValueError("invalid Content-Length")
    body = stream.read(length)
    if len(body) != length:
        raise ValueError("truncated LSP frame")
    payload = json.loads(body.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("LSP message must be a JSON object")
    return payload


def write_frame(stream: io.BufferedIOBase, message: dict) -> None:
    body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    stream.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii"))
    stream.write(body)
    stream.flush()


class KnotLsp:
    """In-memory document state with CLI-backed KnotLang language features."""

    def __init__(
        self,
        knot: pathlib.Path | None = None,
        target: str = "lbm01",
        module_paths: list[str] | None = None,
    ) -> None:
        self.knot = knot or locate_knot()
        self.target = target
        self.module_paths = module_paths or []
        self.docs: dict[str, str] = {}
        self.out: list[dict] = []
        self.shutdown_received = False
        self._tmp = tempfile.TemporaryDirectory(prefix="knot-lsp-")
        self._seq = 0
        self.catalog = self._load_catalog()
        self.completion_items = self._load_completions()

    def close(self) -> None:
        self._tmp.cleanup()

    def _run(self, args: list[str]) -> tuple[int, dict | None, str]:
        proc = subprocess.run(
            [str(self.knot), *args, "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        try:
            payload = json.loads(proc.stdout) if proc.stdout.strip() else None
        except json.JSONDecodeError:
            payload = None
        return proc.returncode, payload, proc.stderr

    def _load_catalog(self) -> dict[str, str]:
        _, payload, _ = self._run(["explain"])
        if not payload or not isinstance(payload.get("catalog"), list):
            return {}
        return {
            item["code"]: f"{item['code']} ({item['meaning']}): {item['description']}"
            for item in payload["catalog"]
            if isinstance(item, dict) and "code" in item
        }

    def _load_completions(self) -> list[dict]:
        items: list[tuple[str, str]] = [
            (word, "Keyword") for word in KEYWORDS
        ] + [(word, "Function") for word in BUILTINS] + [
            (word, "Type") for word in TYPES
        ]
        stdlib = ROOT / "stdlib" / "knotlang"
        if stdlib.is_dir():
            seen = {name for name, _ in items}
            for path in sorted(stdlib.glob("*.knot")):
                for match in re.finditer(r"^pub\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\b", path.read_text(encoding="utf-8"), re.M):
                    name = match.group(1)
                    if name not in seen:
                        items.append((name, f"Function ({path.stem})"))
                        seen.add(name)
        return [{"label": label, "kind": kind, "detail": "KnotLang"} for label, kind in items]

    def _temp_source(self, uri: str, text: str) -> pathlib.Path:
        self._seq += 1
        base = pathlib.Path(uri).name or "document.knot"
        if not base.endswith(".knot"):
            base += ".knot"
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", base)
        path = pathlib.Path(self._tmp.name) / f"{self._seq}-{safe}"
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    def _check_args(self, source: pathlib.Path) -> list[str]:
        args = ["check", str(source), "--target", self.target]
        for directory in self.module_paths:
            args.extend(["--module-path", directory])
        return args

    def _diagnostics(self, uri: str, text: str) -> list[dict]:
        source = self._temp_source(uri, text)
        _, payload, _ = self._run(self._check_args(source))
        if payload is None:
            return [{
                "range": {"start": {"line": 0, "character": 0}, "end": {"line": 0, "character": 0}},
                "severity": 1,
                "source": "knot",
                "code": "K000",
                "message": "knot check produced no diagnostics envelope",
            }]
        out: list[dict] = []
        lines = text.splitlines()
        for item in payload.get("diagnostics", []):
            loc = item.get("location")
            match = LOCATION_RE.match(loc) if isinstance(loc, str) else None
            if match:
                line = max(0, int(match.group("line")) - 1)
                col = max(0, int(match.group("col")) - 1)
                line_len = len(lines[line]) if line < len(lines) else 0
                end_col = min(line_len, col + 1)
            else:
                line, col, end_col = 0, 0, 0
            message = str(item.get("message", ""))
            help_text = item.get("help")
            if help_text:
                message = f"{message}\nhelp: {help_text}"
            out.append({
                "range": {
                    "start": {"line": line, "character": col},
                    "end": {"line": line, "character": end_col},
                },
                "severity": 1 if item.get("severity") == "error" else 2,
                "source": "knot",
                "code": item.get("code", "K000"),
                "message": message,
            })
        return out

    def _publish(self, uri: str, text: str) -> None:
        self.out.append({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {"uri": uri, "diagnostics": self._diagnostics(uri, text)},
        })

    def _format(self, uri: str, text: str) -> list[dict]:
        source = self._temp_source(uri, text)
        _, payload, _ = self._run(["fmt", str(source)])
        if payload is None or payload.get("ok") is not True:
            return []
        formatted = str(payload.get("formatted", text))
        if formatted == text:
            return []
        line_count = len(text.splitlines())
        last_len = len(text.splitlines()[-1]) if text.splitlines() else 0
        return [{
            "range": {
                "start": {"line": 0, "character": 0},
                "end": {"line": max(0, line_count - 1), "character": last_len},
            },
            "newText": formatted,
        }]

    def _hover(self, uri: str, line: int, character: int) -> dict | None:
        text = self.docs.get(uri, "")
        lines = text.splitlines()
        if line >= len(lines):
            return None
        row = lines[line]
        start = min(character, len(row))
        left = row[:start]
        match = re.search(r"([A-Za-z_][A-Za-z0-9_]*)$", left)
        if not match:
            return None
        tail = re.match(r"[A-Za-z0-9_]*", row[start:])
        word = match.group(1) + (tail.group(0) if tail else "")
        contents: str | None = None
        if word in self.catalog:
            contents = self.catalog[word]
        elif word in BUILTINS:
            contents = f"`{word}` — KnotLang builtin / standard library function."
        elif word in KEYWORDS:
            contents = f"`{word}` — KnotLang keyword."
        elif word in TYPES:
            contents = f"`{word}` — KnotLang primitive or built-in type."
        if contents is None:
            return None
        return {
            "contents": {"kind": "markdown", "value": contents},
            "range": {
                "start": {"line": line, "character": match.start(1)},
                "end": {"line": line, "character": match.start(1) + len(word)},
            },
        }

    def handle(self, message: dict) -> dict | None:
        """Process one LSP message; return a response (or None for notifications)."""
        method = message.get("method")
        msg_id = message.get("id")
        params = message.get("params") or {}

        def reply(result: object) -> dict | None:
            return None if msg_id is None else {"jsonrpc": "2.0", "id": msg_id, "result": result}

        def error(code: int, text: str) -> dict | None:
            return None if msg_id is None else {
                "jsonrpc": "2.0", "id": msg_id,
                "error": {"code": code, "message": text},
            }

        if method == "initialize":
            return reply({
                "serverInfo": {"name": "knot-lsp", "version": "0.3.0"},
                "capabilities": {
                    "textDocumentSync": {"openClose": True, "change": 1, "save": {"includeText": False}},
                    "completionProvider": {"triggerCharacters": [".", ":"], "resolveProvider": False},
                    "hoverProvider": True,
                    "documentFormattingProvider": True,
                },
            })
        if method == "initialized":
            return None
        if method in ("textDocument/didOpen", "textDocument/didChange", "textDocument/didSave"):
            if method == "textDocument/didOpen":
                doc = params.get("textDocument") or {}
                uri, text = doc.get("uri"), doc.get("text")
            else:
                doc = params.get("textDocument") or {}
                uri = doc.get("uri")
                if method == "textDocument/didChange":
                    changes = params.get("contentChanges") or []
                    text = changes[-1].get("text") if changes else self.docs.get(uri, "")
                else:
                    text = params.get("text") or self.docs.get(uri, "")
            if not isinstance(uri, str) or not isinstance(text, str):
                return error(-32602, "invalid textDocument params")
            self.docs[uri] = text
            self._publish(uri, text)
            return None
        if method == "textDocument/didClose":
            uri = (params.get("textDocument") or {}).get("uri")
            if isinstance(uri, str):
                self.docs.pop(uri, None)
                self.out.append({
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": {"uri": uri, "diagnostics": []},
                })
            return None
        if method == "textDocument/formatting":
            uri = (params.get("textDocument") or {}).get("uri")
            if not isinstance(uri, str) or uri not in self.docs:
                return error(-32602, "unknown textDocument")
            return reply(self._format(uri, self.docs[uri]))
        if method == "textDocument/hover":
            uri = (params.get("textDocument") or {}).get("uri")
            pos = params.get("position") or {}
            if not isinstance(uri, str) or uri not in self.docs:
                return error(-32602, "unknown textDocument")
            return reply(self._hover(uri, int(pos.get("line", 0)), int(pos.get("character", 0))))
        if method == "textDocument/completion":
            return reply(self.completion_items)
        if method == "shutdown":
            self.shutdown_received = True
            return reply(None)
        if method == "exit":
            return None
        if method == "$/cancelRequest":
            return None
        return error(-32601, f"method not found: {method}")

    def drain(self) -> list[dict]:
        pending, self.out = self.out, []
        return pending


def self_test() -> None:
    hello = (ROOT / "tests" / "fixtures" / "knot" / "hello.knot").read_text(encoding="utf-8")
    lsp = KnotLsp()
    try:
        init = lsp.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert init and init["result"]["capabilities"]["documentFormattingProvider"] is True
        assert lsp.handle({"jsonrpc": "2.0", "method": "initialized", "params": {}}) is None

        uri = "file:///tmp/valid.knot"
        assert lsp.handle({
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": uri, "languageId": "knot", "version": 1, "text": hello}},
        }) is None
        diag = lsp.drain()
        assert len(diag) == 1 and diag[0]["params"]["diagnostics"] == [], diag

        bad_uri = "file:///tmp/bad.knot"
        bad = "module \"x\";\nfn main() -> u64 { return \"bad\"; }\n"
        lsp.handle({
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": bad_uri, "languageId": "knot", "version": 1, "text": bad}},
        })
        published = lsp.drain()[0]["params"]["diagnostics"]
        k301 = [d for d in published if d["code"] == "K301"]
        assert k301 and k301[0]["range"]["start"]["line"] == 1, published

        messy = "module  \"x\";\r\n\r\n  fn f()->u64{\r\nreturn 1;\r\n}\r\n"
        fmt_uri = "file:///tmp/messy.knot"
        lsp.docs[fmt_uri] = messy
        edits = lsp.handle({
            "jsonrpc": "2.0", "id": 2, "method": "textDocument/formatting",
            "params": {"textDocument": {"uri": fmt_uri}, "options": {"tabSize": 4}},
        })
        assert edits and edits["result"], edits
        formatted = edits["result"][0]["newText"]
        assert formatted == "module  \"x\";\n\nfn f()->u64{\n    return 1;\n}\n", formatted
        lsp.docs[fmt_uri] = formatted
        again = lsp.handle({
            "jsonrpc": "2.0", "id": 3, "method": "textDocument/formatting",
            "params": {"textDocument": {"uri": fmt_uri}, "options": {"tabSize": 4}},
        })
        assert again["result"] == [], again

        comp = lsp.handle({"jsonrpc": "2.0", "id": 4, "method": "textDocument/completion", "params": {}})
        labels = {item["label"] for item in comp["result"]}
        for expected in ("pub", "match", "array_set", "clamp", "option_unwrap_or"):
            assert expected in labels, expected

        hover_uri = "file:///tmp/hover.knot"
        lsp.docs[hover_uri] = "/// K301 type mismatch\nmodule \"x\";\n"
        hover = lsp.handle({
            "jsonrpc": "2.0", "id": 5, "method": "textDocument/hover",
            "params": {"textDocument": {"uri": hover_uri}, "position": {"line": 0, "character": 5}},
        })
        assert hover and hover["result"] is not None, hover
        assert "K301" in hover["result"]["contents"]["value"]

        unknown = lsp.handle({"jsonrpc": "2.0", "id": 6, "method": "textDocument/unknown", "params": {}})
        assert unknown["error"]["code"] == -32601

        assert lsp.handle({"jsonrpc": "2.0", "id": 7, "method": "shutdown", "params": {}}) == {"jsonrpc": "2.0", "id": 7, "result": None}
        assert lsp.shutdown_received is True

        # Framing round-trip (UTF-8 body, exact Content-Length).
        buf = io.BytesIO()
        write_frame(buf, {"jsonrpc": "2.0", "id": 8, "method": "initialize", "params": {}})
        buf.seek(0)
        assert read_frame(buf) == {"jsonrpc": "2.0", "id": 8, "method": "initialize", "params": {}}
        assert read_frame(buf) is None
        print("[PASS] knot-lsp: diagnostics, formatting, completion, hover, shutdown and framing OK")
    finally:
        lsp.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Minimal KnotLang LSP server")
    parser.add_argument("--stdio", action="store_true", help="run stdio LSP loop")
    parser.add_argument("--self-test", action="store_true", help="run built-in integration checks")
    parser.add_argument("--target", default="lbm01", choices=("lbm01", "lbm02-sc"))
    parser.add_argument("--module-path", action="append", default=[])
    args = parser.parse_args()
    if args.self_test and args.stdio:
        parser.error("--self-test and --stdio are mutually exclusive")
    if args.self_test:
        self_test()
        return 0
    if not args.stdio:
        parser.error("specify --stdio or --self-test")
    server = KnotLsp(target=args.target, module_paths=args.module_path)
    exit_code = 0
    try:
        while True:
            message = read_frame(sys.stdin.buffer)
            if message is None:
                break
            response = server.handle(message)
            for notification in server.drain():
                write_frame(sys.stdout.buffer, notification)
            if response is not None:
                write_frame(sys.stdout.buffer, response)
            if message.get("method") == "exit":
                exit_code = 0 if server.shutdown_received else 1
                break
    finally:
        server.close()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
