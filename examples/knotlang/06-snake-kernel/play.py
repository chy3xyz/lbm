#!/usr/bin/env python3
"""Host driver and independent oracle for the KnotLang Snake step kernel.

KnotLang verifies and executes exactly one pure transition per invocation:
  step(body, len, food, dir, turn, width, height, tick) -> StepResult
This host owns the frame loop, input, rendering and an independent Python
oracle that checks every step against the compiled LBM 0.2 Stage A binary.

Usage:
  python3 play.py --replay [--out <dir>]   # deterministic oracle + fail-closed suite
  python3 play.py --demo                  # print an ASCII replay transcript
  python3 play.py --interactive           # play in a terminal (w/a/s/d, q)
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]  # lbm/
MAX_LEN = 16
TURN_TABLE = [0, 1, 2, 3, 3, 0, 1, 2, 1, 2, 3, 0]


def pad_body(points: list[tuple[int, int]]) -> list[dict[str, int]]:
    body = [{"x": x, "y": y} for x, y in points[:MAX_LEN]]
    body += [{"x": 0, "y": 0}] * (MAX_LEN - len(body))
    return body


def oracle_step(
    body: list[tuple[int, int]],
    length: int,
    food: tuple[int, int],
    direction: int,
    turn: int,
    width: int,
    height: int,
    tick: int,
) -> dict:
    """Independent reference implementation of the KnotLang kernel."""
    def finish(code: int, out_body: list[tuple[int, int]], length_: int, food_: tuple[int, int], dir_: int, score_: int) -> dict:
        padded = out_body[:MAX_LEN] + [(0, 0)] * max(0, MAX_LEN - len(out_body))
        return {"code": code, "body": padded, "len": length_, "food": food_, "dir": dir_, "score": score_}

    if length == 0 or length > MAX_LEN or direction > 3 or turn > 2 or width == 0 or height == 0:
        return finish(2, body, length, food, direction, 0)
    nd = TURN_TABLE[turn * 4 + direction]
    hx, hy = body[0]
    nx, ny = [(hx, hy - 1), (hx + 1, hy), (hx, hy + 1), (hx - 1, hy)][nd]
    wall = (
        (nd == 0 and hy == 0)
        or (nd == 1 and hx + 1 >= width)
        or (nd == 2 and hy + 1 >= height)
        or (nd == 3 and hx == 0)
    )
    if wall:
        return finish(2, body, length, food, nd, 0)
    ate = (nx, ny) == food
    tail = body[length - 1]
    hit_all = any(body[i] == (nx, ny) for i in range(length))
    if hit_all and (ate or tail != (nx, ny)):
        return finish(2, body, length, food, nd, 0)
    moved = [(nx, ny)] + body[: MAX_LEN - 1]
    if ate:
        new_len = length + 1 if length < MAX_LEN else length
        chosen = None
        for salt in (tick + 1, tick + 2, tick + 3):
            cand = ((salt * 13 + 7) % width, (salt * 29 + 11) % height)
            if cand not in moved[:new_len]:
                chosen = cand
                break
        if chosen is None:
            chosen = ((tick + 1) * 13 + 7) % width, ((tick + 1) * 29 + 11) % height
        return finish(1, moved, new_len, chosen, nd, 10)
    return finish(0, moved, length, food, nd, 0)


def run_json(cmd: list[str], allow_failure: bool = False) -> tuple[int, dict]:
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"non-JSON response from {cmd}: stdout={proc.stdout!r} stderr={proc.stderr!r}") from exc
    if not allow_failure and (proc.returncode != 0 or data.get("ok") is not True):
        raise RuntimeError(f"command failed rc={proc.returncode}: {cmd}\n{json.dumps(data, indent=2)}")
    return proc.returncode, data


def parse_output(outputs: list) -> dict:
    assert len(outputs) == 1, outputs
    event, code, body, length, food, direction, score = outputs[0]
    assert isinstance(event, dict) and event["payload"] is None, event
    assert event["variant_index"] == code, (event, code)
    assert len(body) == MAX_LEN, body
    return {
        "code": code,
        "body": [(p[0], p[1]) for p in body],
        "len": length,
        "food": (food[0], food[1]),
        "dir": direction,
        "score": score,
    }


def build_binary(knot: str, binary: Path, source: Path) -> dict:
    _, data = run_json([knot, "build", str(source), "--target", "lbm02-sc", "--out", str(binary), "--json"])
    assert data["harmony_passed"] and data["verified"], data
    return data


def step_state(
    knot: str,
    binary: Path,
    state: dict,
    turn: int,
    width: int,
    height: int,
    tick: int,
    expect: dict,
) -> dict:
    args = [
        pad_body(state["body"]),
        state["len"],
        {"x": state["food"][0], "y": state["food"][1]},
        state["dir"],
        turn,
        width,
        height,
        tick,
    ]
    _, run = run_json([knot, "run", str(binary), "--target", "lbm02-sc", "--input", json.dumps(args), "--json"])
    got = parse_output(run["outputs"])
    assert got == expect, f"step mismatch (turn={turn}, tick={tick}):\n got={got}\n exp={expect}"
    ev = run["evidence"]
    assert ev["abi_version"] == 2, ev
    assert ev["status"] == "RETURNED", ev
    assert ev["module_hash"] == state["binary_hash"], ev
    assert ev["semantic_contract_hash"] == state["semantic_contract_hash"], ev
    state.update(body=got["body"], len=got["len"], food=got["food"], dir=got["dir"], score=got["score"])
    state["last_evidence"] = {"outputs_digest": ev["outputs_digest"], "evidence_digest": run["evidence_digest"]}
    return got


def render(state: dict, width: int, height: int, tick: int) -> str:
    grid = [["." for _ in range(width)] for _ in range(height)]
    fx, fy = state["food"]
    if 0 <= fx < width and 0 <= fy < height:
        grid[fy][fx] = "*"
    for i in range(state["len"] - 1, -1, -1):
        x, y = state["body"][i]
        if 0 <= x < width and 0 <= y < height:
            grid[y][x] = "@" if i == 0 else "o"
    header = (
        f"tick={tick} score={state.get('total_score', state['score'])} "
        f"len={state['len']} dir={state['dir']} status={state['status']}"
    )
    return header + "\n" + "\n".join("".join(row) for row in grid)


def replay(knot: str, binary: Path, out_dir: Path | None) -> dict:
    source = HERE / "main.knot"
    build = build_binary(knot, binary, source)
    _, verify = run_json([knot, "verify", str(binary), "--target", "lbm02-sc", "--json"])
    assert verify["ok"] and verify["module_hash"] == build["binary_hash"], verify

    width, height = 8, 8
    state = {
        "body": [(3, 3), (2, 3), (1, 3)],
        "len": 3,
        "food": (4, 3),
        "dir": 1,
        "score": 0,
        "total_score": 0,
        "status": "RUNNING",
        "binary_hash": build["binary_hash"],
        "semantic_contract_hash": build["semantic_contract_hash"],
        "last_evidence": {},
    }
    # Sequence: eat, turn left, walk, turn right, wall crash, then restart and
    # self-collision crash. Every step is cross-checked with the oracle.
    script = [
        (0, (5, 3)),   # eat at (4,3), grow to 4, deterministic respawn
        (0, None),     # right, no food
        (1, None),     # left 90 deg -> up
        (2, None),     # right 90 deg -> right
        (0, (7, 3)),   # eat again, grow to 5
        (0, None),     # hit right wall -> CRASHED
    ]
    frames = []
    for tick, (turn, forced_food) in enumerate(script, start=1):
        if forced_food is not None:
            state["food"] = forced_food
        expect = oracle_step(state["body"], state["len"], state["food"], state["dir"], turn, width, height, tick)
        got = step_state(knot, binary, state, turn, width, height, tick, expect)
        state["total_score"] += got["score"]
        state["status"] = "CRASHED" if got["code"] == 2 else ("ATE" if got["code"] == 1 else "RUNNING")
        frames.append({
            "tick": tick,
            "turn": turn,
            "result": got,
            "evidence": state["last_evidence"],
            "ascii": render(state, width, height, tick),
        })
        if got["code"] == 2:
            break
    assert state["status"] == "CRASHED" and state["total_score"] == 20 and state["len"] == 5, state

    # Determinism: re-running tick 3 from its predecessor snapshot must yield
    # the same transition and the same evidence digest.
    first = frames[2]
    snap = frames[1]["result"]
    replay_state = {
        "body": snap["body"], "len": snap["len"], "food": snap["food"], "dir": snap["dir"], "score": snap["score"],
        "binary_hash": build["binary_hash"], "semantic_contract_hash": build["semantic_contract_hash"], "last_evidence": {},
    }
    got_again = step_state(knot, binary, replay_state, 1, width, height, 3,
                           oracle_step(snap["body"], snap["len"], snap["food"], snap["dir"], 1, width, height, 3))
    assert got_again == first["result"], (got_again, first["result"])
    assert replay_state["last_evidence"] == first["evidence"], (replay_state["last_evidence"], first["evidence"])

    # Self-collision: a 4-cell loop with the head moving into its own body.
    loop = {
        "body": [(2, 2), (2, 3), (3, 3), (3, 2)], "len": 4, "food": (0, 0), "dir": 3, "score": 0,
        "status": "RUNNING", "binary_hash": build["binary_hash"],
        "semantic_contract_hash": build["semantic_contract_hash"], "last_evidence": {},
    }
    expect = oracle_step(loop["body"], loop["len"], loop["food"], loop["dir"], 1, width, height, 1)
    got = step_state(knot, binary, loop, 1, width, height, 1, expect)
    assert got["code"] == 2 and got["body"] == loop["body"], got

    # Fail-closed negative cases: invalid parameters and malformed JSON input.
    bad_cases = [
        ("len=0", [pad_body([]), 0, {"x": 0, "y": 0}, 1, 0, 8, 8, 1], 2),
        ("dir=4", [pad_body([(3, 3)]), 1, {"x": 4, "y": 3}, 4, 0, 8, 8, 1], 2),
        ("turn=3", [pad_body([(3, 3)]), 1, {"x": 4, "y": 3}, 1, 3, 8, 8, 1], 2),
        ("width=0", [pad_body([(3, 3)]), 1, {"x": 4, "y": 3}, 1, 0, 0, 8, 1], 2),
    ]
    for label, args, expected_code in bad_cases:
        _, res = run_json([knot, "run", str(binary), "--target", "lbm02-sc", "--input", json.dumps(args), "--json"])
        assert parse_output(res["outputs"])["code"] == expected_code, (label, res)
    rc, malformed = run_json([knot, "run", str(binary), "--target", "lbm02-sc", "--input", '{"bad":1}', "--json"], allow_failure=True)
    assert rc == 1 and malformed["ok"] is False, malformed
    rc, cross_abi = run_json([knot, "verify", str(binary), "--target", "lbm01", "--json"], allow_failure=True)
    assert rc == 1 and cross_abi["ok"] is False and "unsupported-format" in json.dumps(cross_abi), cross_abi

    summary = {
        "binary_hash": build["binary_hash"],
        "semantic_contract_hash": build["semantic_contract_hash"],
        "steps": len(frames) + 1,
        "score": state["total_score"],
        "final_len": state["len"],
        "negative_cases": len(bad_cases) + 2,
        "evidence_digest_tick_3": replay_state["last_evidence"]["evidence_digest"],
    }
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "replay.json").write_text(json.dumps({"summary": summary, "frames": frames}, indent=2))
        (out_dir / "snake.lbm02sc").write_bytes(binary.read_bytes())
    return summary


def interactive(knot: str, binary: Path, source: Path, width: int, height: int) -> None:
    build = build_binary(knot, binary, source)
    state = {
        "body": [(width // 2, height // 2), (width // 2 - 1, height // 2), (width // 2 - 2, height // 2)],
        "len": 3, "food": (width // 2 + 1, height // 2), "dir": 1, "score": 0, "total_score": 0,
        "status": "RUNNING", "binary_hash": build["binary_hash"],
        "semantic_contract_hash": build["semantic_contract_hash"], "last_evidence": {},
    }
    ticks = 0
    print("Snake step kernel on KnotLang / LBM02SC. Keys: w/a/s/d (or arrows), q to quit.")
    while state["status"] == "RUNNING":
        print(render(state, width, height, ticks))
        key = read_key()
        if key in ("q", "Q"):
            break
        # w/a/s/d denotes absolute direction; convert to a 90-degree turn.
        turn = 0
        want = {"w": 0, "d": 1, "s": 2, "a": 3, "W": 0, "D": 1, "S": 2, "A": 3}.get(key)
        if want is not None:
            turn = (want - state["dir"]) % 4
            if turn == 3:  # reject direct reversal in the host
                turn = 0
        ticks += 1
        expect = oracle_step(state["body"], state["len"], state["food"], state["dir"], turn, width, height, ticks)
        got = step_state(knot, binary, state, turn, width, height, ticks, expect)
        state["total_score"] += got["score"]
        state["status"] = "CRASHED" if got["code"] == 2 else ("ATE" if got["code"] == 1 else "RUNNING")
    print(render(state, width, height, ticks))
    print(f"final score={state['total_score']} len={state['len']} status={state['status']}")


def read_key() -> str:
    try:
        import termios
        import tty
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            ch = sys.stdin.read(1)
            if ch == "\x1b":
                nxt = sys.stdin.read(2)
                return {"A": "w", "B": "s", "C": "d", "D": "a"}.get(nxt[-1], "q")
            return ch
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
    except Exception:
        return sys.stdin.readline().strip()[:1] or "q"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--knot", default=str(ROOT / "target/debug/knot"))
    parser.add_argument("--binary", default=str(ROOT / "target/examples/snake-kernel/snake.lbm02sc"))
    parser.add_argument("--source", default=str(HERE / "main.knot"))
    parser.add_argument("--width", type=int, default=8)
    parser.add_argument("--height", type=int, default=8)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--replay", action="store_true")
    mode.add_argument("--demo", action="store_true")
    mode.add_argument("--interactive", action="store_true")
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    binary = Path(args.binary)
    binary.parent.mkdir(parents=True, exist_ok=True)
    if args.replay:
        summary = replay(args.knot, binary, Path(args.out) if args.out else None)
        print("snake-kernel replay: " + json.dumps(summary, sort_keys=True))
    elif args.demo:
        summary = replay(args.knot, binary, Path(args.out) if args.out else None)
        print("snake-kernel demo: " + json.dumps(summary, sort_keys=True))
    else:
        interactive(args.knot, binary, Path(args.source), args.width, args.height)


if __name__ == "__main__":
    main()
