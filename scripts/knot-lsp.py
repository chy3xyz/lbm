#!/usr/bin/env python3
"""Language Server Protocol (LSP 3.17) bridge for KnotLang.

The server is a thin, stdlib-only client of the `knot` CLI: diagnostics come
from `knot check --json`, formatting from `knot fmt --json`, and diagnostic-code
descriptions from `knot explain --json`. Semantic navigation (document symbols,
go-to-definition, signature help, symbol-aware hover/completion) is derived
purely from the open document, its `import`ed modules and the curated
`stdlib/knotlang/` catalog. It never bypasses the compiler or verifier.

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
import urllib.parse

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
    "bytes_len", "bytes_get", "bytes_slice", "bytes_concat",
    "option_unwrap_or_any", "option_is_some_any", "option_is_none_any",
    "option_to_result_any", "result_unwrap_or_any", "result_is_ok_any",
    "result_err_unwrap_or_any", "result_to_option_any", "array_first_or",
    "array_get_or_any",
]
TYPES = ["u64", "bool", "unit", "bytes", "hash256", "Option", "Result"]
LOCATION_RE = re.compile(r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+)$")
WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
FN_RE = re.compile(
    r"^[ \t]*(?:(?:pub|private)[ \t]+)?fn[ \t]+([A-Za-z_]\w*)[ \t]*"
    r"(?:<([^<>]+)>[ \t]*)?\(([^)]*)\)"
    r"[ \t]*(?:->[ \t]*([^{;]+))?[ \t]*\{",
    re.M,
)
TYPE_RE = re.compile(
    r"^[ \t]*(?:(?:pub|private)[ \t]+)?(struct|enum|type)[ \t]+([A-Za-z_]\w*)",
    re.M,
)
LET_RE = re.compile(r"\blet[ \t]+([A-Za-z_]\w*)[ \t]*(?::[ \t]*([^=;]+))?[ \t]*=")
IMPORT_RE = re.compile(r'^[ \t]*import[ \t]+"([^"]+)"', re.M)
CAPABILITY_RE = re.compile(r"^[ \t]*capability[ \t]+([A-Za-z_]\w*)", re.M)
ENUM_BLOCK_RE = re.compile(
    r"^[ \t]*(?:(?:pub|private)[ \t]+)?enum[ \t]+([A-Za-z_]\w*)[ \t]*\{([^{}]*)\}",
    re.M,
)
ENUM_VARIANT_RE = re.compile(r"([A-Za-z_]\w*)[ \t]*(?:\([^)]*\))?")

MAX_IMPORTED_MODULES = 16
MAX_MODULE_BYTES = 1024 * 1024

# LSP 3.17 SymbolKind values.
SYMBOL_KIND = {
    "module": 2,
    "field": 8,
    "enum": 10,
    "function": 12,
    "variable": 13,
    "constant": 14,
    "enum_member": 22,
    "struct": 23,
}


def uri_to_path(uri: str) -> pathlib.Path | None:
    """Convert a `file://` URI to a local path, or None for non-file URIs."""
    parsed = urllib.parse.urlparse(uri)
    if parsed.scheme != "file":
        return None
    path = urllib.parse.unquote(parsed.path)
    if os.name == "nt" and re.match(r"^/[A-Za-z]:", path):
        path = path[1:]
    return pathlib.Path(path)


def norm_path(path: str) -> str:
    """Normalize a path-like string for fail-closed diagnostic URI routing."""
    return os.path.normcase(os.path.abspath(path))


def exact_path_keys(path: str) -> set[str]:
    """Return path aliases (including resolved short/long names on Windows)."""
    keys = {norm_path(path)}
    try:
        keys.add(norm_path(os.path.realpath(path)))
    except OSError:
        pass
    return keys


def offset_to_line_col(text: str, offset: int) -> tuple[int, int]:
    """Convert a UTF-8 codepoint offset to a 0-based (line, character) pair."""
    prefix = text[:offset]
    line = prefix.count("\n")
    last_nl = prefix.rfind("\n")
    return line, offset - last_nl - 1


def word_at(text: str, line: int, character: int) -> tuple[str, int, int] | None:
    """Return (word, start_char, end_char) at a 0-based LSP position."""
    lines = text.splitlines()
    if line < 0 or line >= len(lines):
        return None
    row = lines[line]
    col = min(max(0, character), len(row))
    start = col
    while start > 0 and (row[start - 1].isalnum() or row[start - 1] == "_"):
        start -= 1
    end = col
    while end < len(row) and (row[end].isalnum() or row[end] == "_"):
        end += 1
    word = row[start:end]
    return (word, start, end) if word else None


def active_parameter(text: str, line: int, character: int) -> tuple[str, int] | None:
    """Find the enclosing call's callee name and 0-based active argument index."""
    lines = text.splitlines()
    if line < 0 or line >= len(lines):
        return None
    row = lines[line]
    col = min(max(0, character), len(row))
    depth = 0
    commas = 0
    for pos in range(col - 1, -1, -1):
        ch = row[pos]
        if ch == ")":
            depth += 1
        elif ch == "(":
            if depth == 0:
                match = re.search(r"([A-Za-z_]\w*)(?:[ \t]*<[^<>]*>)?[ \t]*$", row[:pos])
                return (match.group(1), commas) if match else None
            depth -= 1
        elif ch == "," and depth == 0:
            commas += 1
    return None


def parse_symbols(text: str, *, exported_only: bool = False) -> list[dict]:
    """Extract lightweight, deterministic top-level and local symbols."""
    lines = text.splitlines()
    symbols: list[dict] = []
    for match in TYPE_RE.finditer(text):
        prefix = text[match.start():match.start() + 20].lstrip()
        if exported_only and not prefix.startswith("pub "):
            continue
        kind_name, name = match.group(1), match.group(2)
        line, col = offset_to_line_col(text, match.start(2))
        symbols.append({
            "name": name,
            "kind": SYMBOL_KIND["enum" if kind_name == "enum" else "struct"],
            "detail": f"{kind_name} {name}",
            "line": line,
            "start": col,
            "end": col + len(name),
            "signature": f"{kind_name} {name}",
            "params": [],
            "exported": prefix.startswith("pub "),
        })
    for match in FN_RE.finditer(text):
        prefix = text[match.start():match.start() + 20].lstrip()
        if exported_only and not prefix.startswith("pub "):
            continue
        name, type_params, params, ret = (
            match.group(1),
            match.group(2),
            match.group(3),
            match.group(4),
        )
        line, col = offset_to_line_col(text, match.start(1))
        parsed_params = [p.strip() for p in params.split(",") if p.strip()]
        generics = f"<{type_params.strip()}>" if type_params else ""
        signature = f"fn {name}{generics}({params}) -> {(ret or 'unit').strip()}"
        symbols.append({
            "name": name,
            "kind": SYMBOL_KIND["function"],
            "detail": signature,
            "line": line,
            "start": col,
            "end": col + len(name),
            "signature": signature,
            "params": parsed_params,
            "exported": prefix.startswith("pub "),
        })
    if not exported_only:
        for match in LET_RE.finditer(text):
            line, col = offset_to_line_col(text, match.start(1))
            ty = (match.group(2) or "").strip()
            name = match.group(1)
            symbols.append({
                "name": name,
                "kind": SYMBOL_KIND["variable"],
                "detail": f"let {name}" + (f": {ty}" if ty else ""),
                "line": line,
                "start": col,
                "end": col + len(name),
                "signature": f"let {name}: {ty or 'inferred'}",
                "params": [],
                "exported": False,
            })
        for match in CAPABILITY_RE.finditer(text):
            line, col = offset_to_line_col(text, match.start(1))
            name = match.group(1)
            symbols.append({
                "name": name,
                "kind": SYMBOL_KIND["constant"],
                "detail": f"capability {name}",
                "line": line,
                "start": col,
                "end": col + len(name),
                "signature": f"capability {name}",
                "params": [],
                "exported": False,
            })
    symbols.sort(key=lambda s: (s["line"], s["start"], s["name"]))
    return symbols


def parse_enum_variants(text: str) -> dict[str, list[str]]:
    """Extract enum variant names for `Enum::` completion."""
    result: dict[str, list[str]] = {}
    for block in ENUM_BLOCK_RE.finditer(text):
        variants = []
        for item in block.group(2).split(";"):
            match = ENUM_VARIANT_RE.search(item.strip())
            if match:
                variants.append(match.group(1))
        if variants:
            result[block.group(1)] = variants
    return result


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

    def _open_doc_by_path(self) -> dict[str, tuple[str, str]]:
        """Index in-memory open documents by their normalized path aliases."""
        index: dict[str, tuple[str, str]] = {}
        for open_uri, body in self.docs.items():
            path = uri_to_path(open_uri)
            if path is None or len(body.encode("utf-8")) > MAX_MODULE_BYTES:
                continue
            entry = (open_uri, body)
            for key in exact_path_keys(str(path)):
                index.setdefault(key, entry)
        return index

    def _imported_sources(self, uri: str, text: str) -> list[tuple[str, str, pathlib.Path]]:
        """Resolve `import "name";` from the document directory and module paths."""
        doc_path = uri_to_path(uri)
        search_dirs: list[pathlib.Path] = []
        if doc_path is not None:
            search_dirs.append(doc_path.parent)
        search_dirs.extend(pathlib.Path(p) for p in self.module_paths)
        open_by_path = self._open_doc_by_path()
        found: list[tuple[str, str, pathlib.Path]] = []
        seen: set[pathlib.Path] = set()
        for match in IMPORT_RE.finditer(text):
            name = match.group(1)
            if "/" in name or "\\" in name or ".." in name:
                continue
            leaf = name if name.endswith(".knot") else name + ".knot"
            for directory in search_dirs:
                resolved = (directory / leaf).resolve()
                if resolved in seen or not resolved.is_file():
                    continue
                try:
                    if resolved.stat().st_size > MAX_MODULE_BYTES:
                        continue
                    # Prefer unsaved editor buffers so navigation and diagnostics
                    # follow the same source as the compiler invocation.
                    hit = next(
                        (open_by_path[k] for k in exact_path_keys(str(resolved)) if k in open_by_path),
                        None,
                    )
                    body = hit[1] if hit is not None else resolved.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
                seen.add(resolved)
                found.append((name, body, resolved))
                break
            if len(found) >= MAX_IMPORTED_MODULES:
                break
        return found

    def _symbols(self, uri: str, text: str) -> list[dict]:
        """Collect local symbols followed by exported symbols of imported modules."""
        items = [{**symbol, "imported": False} for symbol in parse_symbols(text)]
        for name, body, path in self._imported_sources(uri, text):
            for symbol in parse_symbols(body, exported_only=True):
                items.append({
                    **symbol,
                    "detail": f"{symbol['detail']} ({name})",
                    "uri": path.as_uri(),
                    "imported": True,
                })
        return items

    def _document_symbols(self, uri: str, text: str) -> list[dict]:
        return [{
            "name": symbol["name"],
            "kind": symbol["kind"],
            "detail": symbol["detail"],
            "range": {
                "start": {"line": symbol["line"], "character": symbol["start"]},
                "end": {"line": symbol["line"], "character": symbol["end"]},
            },
            "selectionRange": {
                "start": {"line": symbol["line"], "character": symbol["start"]},
                "end": {"line": symbol["line"], "character": symbol["end"]},
            },
        } for symbol in parse_symbols(text)]

    def _definition(self, uri: str, line: int, character: int) -> dict | None:
        text = self.docs.get(uri, "")
        found = word_at(text, line, character)
        if not found:
            return None
        word = found[0]
        # Prefer the innermost (latest) local declaration before the cursor.
        local_matches = [
            s for s in parse_symbols(text)
            if s["name"] == word and s["line"] <= line
        ]
        if local_matches:
            best = local_matches[-1]
            return {
                "uri": uri,
                "range": {
                    "start": {"line": best["line"], "character": best["start"]},
                    "end": {"line": best["line"], "character": best["end"]},
                },
            }
        for _, body, path in self._imported_sources(uri, text):
            for symbol in parse_symbols(body, exported_only=True):
                if symbol["name"] == word:
                    return {
                        "uri": path.as_uri(),
                        "range": {
                            "start": {"line": symbol["line"], "character": symbol["start"]},
                            "end": {"line": symbol["line"], "character": symbol["end"]},
                        },
                    }
        return None

    def _signature_help(self, uri: str, line: int, character: int) -> dict | None:
        text = self.docs.get(uri, "")
        call = active_parameter(text, line, character)
        if not call:
            return None
        name, active = call
        matches = [s for s in self._symbols(uri, text) if s["name"] == name and s["signature"].startswith("fn ")]
        if not matches:
            return None
        sig = matches[0]["signature"]
        parameters = [{"label": p} for p in matches[0]["params"]]
        return {
            "signatures": [{
                "label": sig,
                "documentation": "KnotLang function signature",
                "parameters": parameters,
            }],
            "activeSignature": 0,
            "activeParameter": min(active, max(0, len(parameters) - 1)),
        }

    def _semantic_completion(self, uri: str, text: str, line: int, character: int) -> list[dict]:
        items = list(self.completion_items)
        lines = text.splitlines()
        row = lines[line] if 0 <= line < len(lines) else ""
        prefix = row[:min(max(0, character), len(row))]
        enum_prefix = re.search(r"([A-Za-z_]\w*)::([A-Za-z_]\w*)?$", prefix)
        if enum_prefix:
            variants = parse_enum_variants(text).get(enum_prefix.group(1), [])
            for _, body, _ in self._imported_sources(uri, text):
                variants.extend(parse_enum_variants(body).get(enum_prefix.group(1), []))
            return [{
                "label": f"{enum_prefix.group(1)}::{variant}",
                "kind": SYMBOL_KIND["enum_member"],
                "detail": "KnotLang enum variant",
            } for variant in dict.fromkeys(variants)]
        seen = {item["label"] for item in items}
        for symbol in self._symbols(uri, text):
            if symbol["name"] in seen:
                continue
            seen.add(symbol["name"])
            items.append({
                "label": symbol["name"],
                "kind": symbol["kind"],
                "detail": symbol["detail"],
            })
        return items

    def _semantic_hover(self, uri: str, word: str) -> str | None:
        text = self.docs.get(uri, "")
        for symbol in self._symbols(uri, text):
            if symbol["name"] == word:
                origin = "imported" if symbol.get("imported") else "document"
                return f"`{symbol['signature']}` — KnotLang {origin} symbol."
        return None

    def _temp_source(self, uri: str, text: str) -> pathlib.Path:
        self._seq += 1
        base = pathlib.Path(uri).name or "document.knot"
        if not base.endswith(".knot"):
            base += ".knot"
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", base)
        path = pathlib.Path(self._tmp.name) / f"{self._seq}-{safe}"
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    def _materialize_overlay(
        self, uri: str, text: str
    ) -> tuple[pathlib.Path | None, dict[str, tuple[str, str]]]:
        """Stage unsaved open documents as a highest-priority module-path overlay."""
        open_by_path = self._open_doc_by_path()
        entries: list[tuple[str, str, str]] = []
        queue: list[tuple[str, str]] = [(uri, text)]
        visited: set[str] = {norm_path(uri)}
        while queue and len(entries) < MAX_IMPORTED_MODULES:
            cur_uri, cur_text = queue.pop(0)
            for name, body, path in self._imported_sources(cur_uri, cur_text):
                leaf = name if name.endswith(".knot") else name + ".knot"
                hit = next(
                    (open_by_path[k] for k in exact_path_keys(str(path)) if k in open_by_path),
                    None,
                )
                target_uri = hit[0] if hit is not None else path.as_uri()
                key = norm_path(target_uri)
                if key in visited:
                    continue
                visited.add(key)
                entries.append((leaf, hit[1] if hit is not None else body, target_uri))
                if hit is not None and hit[0] in self.docs:
                    queue.append((hit[0], hit[1]))
        if not entries:
            return None, {}
        self._seq += 1
        overlay = pathlib.Path(self._tmp.name) / f"{self._seq}-overlay"
        overlay.mkdir(parents=True, exist_ok=True)
        routes: dict[str, tuple[str, str]] = {}
        for leaf, body, target_uri in entries:
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", leaf)
            if not safe.endswith(".knot"):
                safe += ".knot"
            target = overlay / safe
            target.write_text(body, encoding="utf-8", newline="\n")
            entry = (target_uri, body)
            for key in exact_path_keys(str(target)):
                routes[key] = entry
        return overlay, routes

    def _check_args(
        self, source: pathlib.Path, uri: str | None = None, overlay_dir: pathlib.Path | None = None
    ) -> list[str]:
        args = ["check", str(source), "--target", self.target]
        doc_path = uri_to_path(uri) if uri is not None else None
        doc_dir = doc_path.parent if doc_path is not None and doc_path.parent.is_dir() else None
        dirs = ([str(overlay_dir)] if overlay_dir is not None else []) + (
            [str(doc_dir)] if doc_dir is not None else []
        ) + list(self.module_paths)
        seen: set[str] = set()
        for directory in dirs:
            key = norm_path(directory)
            if key in seen:
                continue
            seen.add(key)
            args.extend(["--module-path", directory])
        return args

    def _diagnostics(self, uri: str, text: str) -> dict[str, list[dict]]:
        """Route diagnostics to the current document or its imported modules."""
        source = self._temp_source(uri, text)
        overlay_dir, overlay_routes = self._materialize_overlay(uri, text)
        _, payload, _ = self._run(self._check_args(source, uri, overlay_dir))
        by_uri: dict[str, list[dict]] = {uri: []}
        if payload is None:
            by_uri[uri] = [{
                "range": {"start": {"line": 0, "character": 0}, "end": {"line": 0, "character": 0}},
                "severity": 1,
                "source": "knot",
                "code": "K000",
                "message": "knot check produced no diagnostics envelope",
            }]
            return by_uri
        # Fail-closed routing: only the entry document and imports resolved from
        # the document directory / configured module paths may receive diagnostics.
        entry_keys: set[str] = set()
        for candidate in (source.name, str(source), uri):
            entry_keys |= exact_path_keys(candidate)
        imported: dict[str, tuple[str, str]] = dict(overlay_routes)
        by_basename: dict[str, list[tuple[str, str]]] = {}
        for name, body, path in self._imported_sources(uri, text):
            target_uri = path.as_uri()
            for open_uri in self.docs:
                open_path = uri_to_path(open_uri)
                if open_path is not None and open_path.resolve() == path:
                    target_uri = open_uri
                    break
            entry = (target_uri, body)
            for key in exact_path_keys(str(path)) | exact_path_keys(name):
                imported.setdefault(key, entry)
            base = norm_path(path.name)
            if entry not in by_basename.setdefault(base, []):
                by_basename[base].append(entry)
        lines_by_uri = {uri: text.splitlines()}
        for item in payload.get("diagnostics", []):
            loc = item.get("location")
            match = LOCATION_RE.match(loc) if isinstance(loc, str) else None
            if match:
                file_part = match.group("file")
                keys = exact_path_keys(file_part)
                if keys & entry_keys:
                    target_uri = uri
                else:
                    hit = next((imported[k] for k in keys if k in imported), None)
                    if hit is None:
                        base = norm_path(os.path.basename(file_part.replace("\\", "/")))
                        matches = by_basename.get(base, [])
                        if len(matches) == 1:
                            hit = matches[0]
                    if hit is None:
                        # Never misattribute an unresolvable location to the current file.
                        continue
                    target_uri, body = hit
                    lines_by_uri.setdefault(target_uri, self.docs.get(target_uri, body).splitlines())
                line = max(0, int(match.group("line")) - 1)
                col = max(0, int(match.group("col")) - 1)
                lines = lines_by_uri[target_uri]
                line_len = len(lines[line]) if line < len(lines) else 0
                end_col = min(line_len, col + 1)
            else:
                target_uri, line, col, end_col = uri, 0, 0, 0
            message = str(item.get("message", ""))
            help_text = item.get("help")
            if help_text:
                message = f"{message}\nhelp: {help_text}"
            by_uri.setdefault(target_uri, []).append({
                "range": {
                    "start": {"line": line, "character": col},
                    "end": {"line": line, "character": end_col},
                },
                "severity": 1 if item.get("severity") == "error" else 2,
                "source": "knot",
                "code": item.get("code", "K000"),
                "message": message,
            })
        return by_uri

    def _dependent_uris(self, uri: str) -> list[str]:
        """Return open documents that import the given module URI."""
        changed_path = uri_to_path(uri)
        changed_keys = exact_path_keys(str(changed_path)) if changed_path is not None else set()
        changed_leaf = norm_path(changed_path.name) if changed_path is not None else ""
        deps: list[str] = []
        for other_uri, other_text in self.docs.items():
            if other_uri == uri:
                continue
            doc_path = uri_to_path(other_uri)
            search_dirs: list[pathlib.Path] = []
            if doc_path is not None:
                search_dirs.append(doc_path.parent)
            search_dirs.extend(pathlib.Path(p) for p in self.module_paths)
            for name in IMPORT_RE.findall(other_text):
                if "/" in name or "\\" in name or ".." in name:
                    continue
                leaf = name if name.endswith(".knot") else name + ".knot"
                if norm_path(leaf) == changed_leaf and changed_leaf:
                    deps.append(other_uri)
                    break
                if any(
                    exact_path_keys(str((directory / leaf).resolve())) & changed_keys
                    for directory in search_dirs
                ):
                    deps.append(other_uri)
                    break
        return deps

    def _publish(self, uri: str, text: str) -> None:
        combined = self._diagnostics(uri, text)
        for other_uri in self._dependent_uris(uri):
            combined[other_uri] = self._diagnostics(other_uri, self.docs[other_uri]).get(other_uri, [])
        for target_uri, diagnostics in combined.items():
            self.out.append({
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": {"uri": target_uri, "diagnostics": diagnostics},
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
        found = word_at(text, line, character)
        if not found:
            return None
        word, start, end = found
        contents = self._semantic_hover(uri, word)
        if contents is None:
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
                "start": {"line": line, "character": start},
                "end": {"line": line, "character": end},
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
                "serverInfo": {"name": "knot-lsp", "version": "0.3.2"},
                "capabilities": {
                    "textDocumentSync": {"openClose": True, "change": 1, "save": {"includeText": False}},
                    "completionProvider": {"triggerCharacters": [".", ":"], "resolveProvider": False},
                    "hoverProvider": True,
                    "documentFormattingProvider": True,
                    "documentSymbolProvider": True,
                    "definitionProvider": True,
                    "signatureHelpProvider": {"triggerCharacters": ["(", ","]},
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
                deps = [dep for dep in self._dependent_uris(uri) if dep in self.docs]
                self.docs.pop(uri, None)
                combined = {uri: []}
                for other_uri in deps:
                    combined[other_uri] = self._diagnostics(other_uri, self.docs[other_uri]).get(other_uri, [])
                for target_uri, diagnostics in combined.items():
                    self.out.append({
                        "jsonrpc": "2.0",
                        "method": "textDocument/publishDiagnostics",
                        "params": {"uri": target_uri, "diagnostics": diagnostics},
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
            uri = (params.get("textDocument") or {}).get("uri")
            pos = params.get("position") or {}
            if isinstance(uri, str) and uri in self.docs and "line" in pos and "character" in pos:
                return reply(self._semantic_completion(
                    uri,
                    self.docs[uri],
                    int(pos["line"]),
                    int(pos["character"]),
                ))
            return reply(self.completion_items)
        if method == "textDocument/documentSymbol":
            uri = (params.get("textDocument") or {}).get("uri")
            if not isinstance(uri, str) or uri not in self.docs:
                return error(-32602, "unknown textDocument")
            return reply(self._document_symbols(uri, self.docs[uri]))
        if method == "textDocument/definition":
            uri = (params.get("textDocument") or {}).get("uri")
            pos = params.get("position") or {}
            if not isinstance(uri, str) or uri not in self.docs:
                return error(-32602, "unknown textDocument")
            return reply(self._definition(uri, int(pos.get("line", 0)), int(pos.get("character", 0))))
        if method == "textDocument/signatureHelp":
            uri = (params.get("textDocument") or {}).get("uri")
            pos = params.get("position") or {}
            if not isinstance(uri, str) or uri not in self.docs:
                return error(-32602, "unknown textDocument")
            return reply(self._signature_help(uri, int(pos.get("line", 0)), int(pos.get("character", 0))))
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

        semantic_lsp = KnotLsp(module_paths=[str(ROOT / "stdlib" / "knotlang")])
        try:
            caps = lsp.handle({"jsonrpc": "2.0", "id": 6, "method": "initialize", "params": {}})["result"]["capabilities"]
            for key in ("documentSymbolProvider", "definitionProvider", "signatureHelpProvider"):
                assert caps[key], key

            sem_uri = "file:///tmp/semantic.knot"
            sem_text = (
                'module "semantic";\n'
                'import "math";\n'
                "effect PURE;\n"
                "enum Status { Ok(u64); Rejected; }\n"
                "fn helper(x: u64, y: u64) -> u64 {\n"
                "    return x + y;\n"
                "}\n"
                "fn main() -> u64 {\n"
                "    let s: u64 = helper(1, 2);\n"
                "    return clamp(s, 0, 10);\n"
                "}\n"
            )
            semantic_lsp.docs[sem_uri] = sem_text
            symbols = semantic_lsp.handle({
                "jsonrpc": "2.0", "id": 7, "method": "textDocument/documentSymbol",
                "params": {"textDocument": {"uri": sem_uri}},
            })["result"]
            names = {s["name"] for s in symbols}
            assert {"Status", "helper", "main", "s"} <= names, names

            def_line = 8
            def_call = semantic_lsp.handle({
                "jsonrpc": "2.0", "id": 8, "method": "textDocument/definition",
                "params": {"textDocument": {"uri": sem_uri}, "position": {"line": def_line, "character": 19}},
            })["result"]
            assert def_call["uri"] == sem_uri and def_call["range"]["start"]["line"] == 4, def_call

            def_import = semantic_lsp.handle({
                "jsonrpc": "2.0", "id": 9, "method": "textDocument/definition",
                "params": {"textDocument": {"uri": sem_uri}, "position": {"line": 9, "character": 13}},
            })["result"]
            math_text = (ROOT / "stdlib" / "knotlang" / "math.knot").read_text(encoding="utf-8")
            math_clamp_line = math_text[:math_text.index("pub fn clamp")].count("\n")
            assert def_import["uri"].endswith("math.knot")
            assert def_import["range"]["start"]["line"] == math_clamp_line, def_import

            sig = semantic_lsp.handle({
                "jsonrpc": "2.0", "id": 10, "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": sem_uri}, "position": {"line": def_line, "character": 27}},
            })["result"]
            assert sig["signatures"][0]["label"] == "fn helper(x: u64, y: u64) -> u64", sig
            assert sig["activeParameter"] == 1, sig

            sig_import = semantic_lsp.handle({
                "jsonrpc": "2.0", "id": 11, "method": "textDocument/signatureHelp",
                "params": {"textDocument": {"uri": sem_uri}, "position": {"line": 9, "character": 20}},
            })["result"]
            assert sig_import["signatures"][0]["label"] == "fn clamp(v: u64, lo: u64, hi: u64) -> u64", sig_import

            semantic_comp = semantic_lsp.handle({
                "jsonrpc": "2.0", "id": 12, "method": "textDocument/completion",
                "params": {
                    "textDocument": {"uri": sem_uri},
                    "position": {"line": def_line, "character": 10},
                },
            })["result"]
            comp_labels = {item["label"] for item in semantic_comp}
            assert {"helper", "clamp"} <= comp_labels, comp_labels

            enum_uri = "file:///tmp/enum.knot"
            enum_text = 'module "e";\nenum Status { Ok(u64); Rejected; }\nfn main() -> u64 { let x: Status = Status::; return 0; }\n'
            semantic_lsp.docs[enum_uri] = enum_text
            variants = semantic_lsp.handle({
                "jsonrpc": "2.0", "id": 13, "method": "textDocument/completion",
                "params": {
                    "textDocument": {"uri": enum_uri},
                    "position": {
                        "line": 2,
                        "character": enum_text.splitlines()[2].index("Status::;") + len("Status::"),
                    },
                },
            })["result"]
            assert {item["label"] for item in variants} == {"Status::Ok", "Status::Rejected"}, variants

            hover = semantic_lsp.handle({
                "jsonrpc": "2.0", "id": 14, "method": "textDocument/hover",
                "params": {"textDocument": {"uri": sem_uri}, "position": {"line": def_line, "character": 19}},
            })["result"]
            assert hover and "fn helper(x: u64, y: u64) -> u64" in hover["contents"]["value"], hover
        finally:
            semantic_lsp.close()

        # ADR-039 generic declarations, explicit type arguments and calls.
        generic_text = (
            'module "generic";\n'
            "pub fn identity<T>(x: T) -> T {\n    return x;\n}\n"
            "pub fn double<T>(x: T) -> T {\n    return x;\n}\n"
            "fn main() -> u64 {\n    let a = identity<u64>(7);\n"
            "    return double(a);\n}\n"
        )
        generic_uri = "file:///tmp/generic.knot"
        generics_lsp = KnotLsp()
        try:
            generics_lsp.docs[generic_uri] = generic_text
            symbols = generics_lsp._document_symbols(generic_uri, generic_text)
            signatures = [s["detail"] for s in symbols]
            assert "fn identity<T>(x: T) -> T" in signatures, signatures
            assert "fn double<T>(x: T) -> T" in signatures, signatures
            exported = parse_symbols(generic_text, exported_only=True)
            assert {s["name"] for s in exported} == {"identity", "double"}, exported
            hover = generics_lsp._semantic_hover(generic_uri, "identity")
            assert hover and "fn identity<T>(x: T) -> T" in hover, hover
            call_line = generic_text.splitlines().index("    let a = identity<u64>(7);")
            sig_help = generics_lsp._signature_help(generic_uri, call_line, 26)
            assert sig_help and "fn identity<T>(x: T) -> T" in sig_help["signatures"][0]["label"], sig_help
            completions = generics_lsp._semantic_completion(generic_uri, generic_text, call_line, 20)
            assert any(c["label"] == "identity" and "<T>" in c["detail"] for c in completions), completions
            assert any(c["label"] == "bytes_len" for c in completions), completions
            assert generics_lsp._format(generic_uri, generic_text) == []
        finally:
            generics_lsp.close()

        # Multi-module diagnostics: imports resolve from the document directory,
        # and imported-module diagnostics are routed to their own URI.
        with tempfile.TemporaryDirectory(prefix="knot-lsp-modules-") as tmp:
            mod_dir = pathlib.Path(tmp)
            helper = mod_dir / "helper.knot"
            main_path = mod_dir / "main.knot"
            helper_ok = 'module "helper";\neffect PURE;\npub fn double(x: u64) -> u64 {\n    return x * 2;\n}\n'
            main_text = 'module "app";\nimport "helper";\neffect PURE;\nfn main() -> u64 {\n    return double(21);\n}\n'
            helper.write_text(helper_ok, encoding="utf-8")
            main_path.write_text(main_text, encoding="utf-8")
            main_uri = main_path.as_uri()
            helper_uri = helper.as_uri()
            mod_lsp = KnotLsp()
            try:
                mod_lsp.docs[helper_uri] = helper_ok
                mod_lsp.docs[main_uri] = main_text
                routed = mod_lsp._diagnostics(main_uri, main_text)
                assert main_uri in routed and helper_uri not in routed, routed
                assert not any(d["code"] == "K201" for d in routed[main_uri]), routed

                helper.write_text(
                    helper_ok.replace("return x * 2;", 'return "bad";'),
                    encoding="utf-8",
                )
                # Open buffers are authoritative over stale disk content.
                routed = mod_lsp._diagnostics(main_uri, main_text)
                assert not any(d["code"] == "K301" for d in routed.get(helper_uri, [])), routed

                # Unsaved in-memory edits to an import are compiled and routed
                # to the imported document, and dependent diagnostics are refreshed.
                mod_lsp.docs[helper_uri] = helper_ok.replace("return x * 2;", 'return "bad";')
                mod_lsp.out.clear()
                mod_lsp._publish(main_uri, main_text)
                published = {m["params"]["uri"]: m["params"]["diagnostics"] for m in mod_lsp.drain()
                             if m.get("method") == "textDocument/publishDiagnostics"}
                assert helper_uri in published and main_uri in published, published
                k301 = [d for d in published[helper_uri] if d["code"] == "K301"]
                assert k301 and k301[0]["range"]["start"]["line"] == 3, published

                mod_lsp.docs[helper_uri] = helper_ok.replace("pub fn double", "pub fn triple")
                mod_lsp.out.clear()
                mod_lsp._publish(helper_uri, mod_lsp.docs[helper_uri])
                published = {m["params"]["uri"]: m["params"]["diagnostics"] for m in mod_lsp.drain()
                             if m.get("method") == "textDocument/publishDiagnostics"}
                assert any(d["code"] == "K201" and "undefined function `double`" in d["message"]
                           for d in published.get(main_uri, [])), published
            finally:
                mod_lsp.close()

        unknown = lsp.handle({"jsonrpc": "2.0", "id": 15, "method": "textDocument/unknown", "params": {}})
        assert unknown["error"]["code"] == -32601

        assert lsp.handle({"jsonrpc": "2.0", "id": 7, "method": "shutdown", "params": {}}) == {"jsonrpc": "2.0", "id": 7, "result": None}
        assert lsp.shutdown_received is True

        # Framing round-trip (UTF-8 body, exact Content-Length).
        buf = io.BytesIO()
        write_frame(buf, {"jsonrpc": "2.0", "id": 8, "method": "initialize", "params": {}})
        buf.seek(0)
        assert read_frame(buf) == {"jsonrpc": "2.0", "id": 8, "method": "initialize", "params": {}}
        assert read_frame(buf) is None
        print("[PASS] knot-lsp: diagnostics, multi-module routing, unsaved-buffer overlay and dependent refresh, formatting, semantic symbols/definition/signature/completion/hover, shutdown and framing OK")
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
