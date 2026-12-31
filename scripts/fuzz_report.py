#!/usr/bin/env python3
"""Turn fuzz-campaign.sh output into machine-readable release evidence.

The manifest is a tab-separated file written by scripts/fuzz-campaign.sh. This
helper only uses the Python standard library and never runs fuzzing itself.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

SCHEMA = "lbm-fuzz-campaign/1"
GATE_SECONDS = 72 * 60 * 60
DURATION_TOLERANCE_SECONDS = 60
# Five frozen 0.1 TCB targets plus the six KnotLang / LBM 0.2 Stage A targets
# required by ADR-034 D9.
REQUIRED_TARGETS = (
    "parser",
    "verifier",
    "runtime",
    "capsule",
    "registry",
    "knot_parse",
    "knot_ksir_decode",
    "knot_compile_pipeline",
    "lbm_sc_decode",
    "lbm_sc_verify",
    "lbm_sc_run",
)

MANIFEST_COLUMNS = (
    "target",
    "requested_seconds",
    "actual_seconds",
    "status",
    "exit_code",
    "started_at",
    "ended_at",
    "log",
    "artifacts_dir",
    "artifact_count",
    "corpus_before",
    "corpus_after",
)

# Last value wins: libFuzzer prints intermediate and final stats.
STAT_PATTERNS: dict[str, tuple[str, Callable[[str], Any]]] = {
    "executed_units": (r"stat::number_of_executed_units:\s*(\d+)", int),
    "average_exec_per_sec": (
        r"stat::average_exec_per_sec:\s*([0-9]+(?:\.[0-9]+)?)",
        float,
    ),
    "new_features": (r"stat::new_features:\s*(\d+)", int),
    "number_of_crashes": (r"stat::number_of_crashes:\s*(\d+)", int),
    "feature_units": (r"stat::ft_units:\s*(\d+)", int),
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True, help="campaign manifest.tsv")
    parser.add_argument("--toolchain", type=Path, required=True, help="toolchain.txt")
    parser.add_argument("--out", type=Path, required=True, help="campaign run directory")
    parser.add_argument("--seconds", type=int, required=True, help="requested seconds per target")
    parser.add_argument("--parallel", type=int, default=0, help="1 when targets ran concurrently")
    parser.add_argument("--extra-corpus", default="", help="optional extra seed corpus root")
    return parser.parse_args()


def read_manifest(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle, delimiter="\t")
        if reader.fieldnames is None:
            raise ValueError(f"{path}: empty manifest")
        missing = [column for column in MANIFEST_COLUMNS if column not in reader.fieldnames]
        if missing:
            raise ValueError(f"{path}: missing columns {', '.join(missing)}")
        rows = list(reader)
    if not rows:
        raise ValueError(f"{path}: no target rows")
    return rows


def read_toolchain(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    if not path.is_file():
        return result
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            result[key.strip()] = value.strip()
    return result


def parse_log(log_path: Path) -> dict[str, Any]:
    if not log_path.is_file():
        return {}
    text = log_path.read_text(encoding="utf-8", errors="replace")
    stats: dict[str, Any] = {}
    for key, (pattern, cast) in STAT_PATTERNS.items():
        matches = re.findall(pattern, text)
        if matches:
            stats[key] = cast(matches[-1])
    progress = re.findall(r"^#(\d+)\s", text, re.MULTILINE)
    if progress:
        stats["last_progress_execs"] = int(progress[-1])
    return stats


def relative(out_dir: Path, value: str) -> str:
    try:
        return str(Path(value).resolve().relative_to(out_dir.resolve()))
    except (OSError, ValueError):
        return value


def build_report(args: argparse.Namespace) -> dict[str, Any]:
    rows = read_manifest(args.manifest)
    toolchain = read_toolchain(args.toolchain)
    targets: list[dict[str, Any]] = []
    for row in rows:
        stats = parse_log(Path(row["log"]))
        artifact_count = int(row["artifact_count"])
        status = row["status"]
        clean = (
            status == "pass"
            and artifact_count == 0
            and int(stats.get("number_of_crashes", 0)) == 0
        )
        targets.append(
            {
                "target": row["target"],
                "requested_seconds": int(row["requested_seconds"]),
                "actual_seconds": int(row["actual_seconds"]),
                "status": status,
                "exit_code": int(row["exit_code"]),
                "started_at": row["started_at"],
                "ended_at": row["ended_at"],
                "log": relative(args.out, row["log"]),
                "artifacts_dir": relative(args.out, row["artifacts_dir"]),
                "artifact_count": artifact_count,
                "corpus_before": int(row["corpus_before"]),
                "corpus_after": int(row["corpus_after"]),
                "stats": stats,
                "clean": clean,
            }
        )

    names = {target["target"] for target in targets}
    all_clean = bool(targets) and all(target["clean"] for target in targets)
    duration_ok = all(
        target["requested_seconds"] >= GATE_SECONDS
        and target["actual_seconds"] >= GATE_SECONDS - DURATION_TOLERANCE_SECONDS
        for target in targets
    )
    coverage_ok = set(REQUIRED_TARGETS).issubset(names)
    gate_pass = all_clean and duration_ok and coverage_ok

    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_commit": toolchain.get("git_commit", ""),
        "toolchain": {
            "requested": toolchain.get("requested_toolchain", ""),
            "rustc": toolchain.get("rustc", ""),
            "cargo": toolchain.get("cargo", ""),
            "cargo_fuzz": toolchain.get("cargo_fuzz", ""),
        },
        "configuration": {
            "seconds_per_target": args.seconds,
            "hours_per_target": round(args.seconds / 3600, 3),
            "parallel": bool(args.parallel),
            "extra_corpus": args.extra_corpus,
            "targets": [target["target"] for target in targets],
        },
        "gate": {
            "name": "ADR-023 72-hour coverage-guided campaign",
            "required_seconds_per_target": GATE_SECONDS,
            "duration_tolerance_seconds": DURATION_TOLERANCE_SECONDS,
            "required_targets": list(REQUIRED_TARGETS),
            "all_targets_clean": all_clean,
            "duration_ok": duration_ok,
            "coverage_ok": coverage_ok,
            "pass": gate_pass,
        },
        "overall_status": "pass" if all_clean else "fail",
        "targets": targets,
    }


def render_markdown(report: dict[str, Any]) -> str:
    gate = report["gate"]
    lines = [
        "# Fuzz campaign report",
        "",
        f"- Schema: `{report['schema']}`",
        f"- Generated: `{report['generated_at']}`",
        f"- Commit: `{report['git_commit'] or '<unknown>'}`",
        f"- Requested toolchain: `{report['toolchain']['requested'] or '<unknown>'}`",
        f"- Duration per target: {report['configuration']['seconds_per_target']} s "
        f"({report['configuration']['hours_per_target']} h)",
        f"- Parallel: `{report['configuration']['parallel']}`",
        f"- Overall status: **{report['overall_status']}**",
        f"- ADR-023 gate: **{'PASS' if gate['pass'] else 'FAIL'}** "
        f"(clean={gate['all_targets_clean']}, duration={gate['duration_ok']}, "
        f"coverage={gate['coverage_ok']})",
        "",
        "| Target | Status | Requested | Actual | Execs | Execs/s | New features | Crashes | Artifacts | Corpus |",
        "|--------|--------|----------:|-------:|------:|--------:|-------------:|--------:|----------:|-------:|",
    ]
    for target in report["targets"]:
        stats = target["stats"]
        lines.append(
            "| {target} | {status} | {requested}s | {actual}s | {execs} | {rate} | {features} | "
            "{crashes} | {artifacts} | {before}→{after} |".format(
                target=target["target"],
                status=target["status"],
                requested=target["requested_seconds"],
                actual=target["actual_seconds"],
                execs=stats.get("executed_units", stats.get("last_progress_execs", "n/a")),
                rate=stats.get("average_exec_per_sec", "n/a"),
                features=stats.get("new_features", "n/a"),
                crashes=stats.get("number_of_crashes", 0),
                artifacts=target["artifact_count"],
                before=target["corpus_before"],
                after=target["corpus_after"],
            )
        )
    lines.extend(
        [
            "",
            "## Evidence",
            "",
            "- `toolchain.txt` — pinned toolchain, commit and generated timestamp",
            "- `manifest.tsv` — per-target status, duration and artifact counts",
            "- `report.json` — the machine-readable version of this report",
        ]
    )
    for target in report["targets"]:
        lines.append(
            f"- `{target['log']}` — libFuzzer log for `{target['target']}` "
            f"(artifacts: `{target['artifacts_dir']}`)"
        )
    lines.extend(
        [
            "",
            "A gate PASS is release evidence only when the dated ADR-023 addendum references "
            "this report and the run directory is retained with the release.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    args = parse_args()
    try:
        report = build_report(args)
    except (OSError, ValueError, csv.Error) as error:
        print(f"fuzz_report.py: {error}", file=sys.stderr)
        return 2
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (args.out / "report.md").write_text(render_markdown(report), encoding="utf-8")
    print(
        f"fuzz_report.py: wrote {args.out / 'report.json'} and {args.out / 'report.md'} "
        f"(gate={report['gate']['pass']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
