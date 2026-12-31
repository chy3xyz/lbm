#!/usr/bin/env python3
"""Independent oracle for E7: Stage A CFG-inlined branch helpers."""
import argparse
import json
import pathlib
import subprocess
import sys


def run_json(cmd, allow_failure=False):
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0 and not allow_failure:
        raise AssertionError(f"command failed: {cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return proc.returncode, json.loads(proc.stdout)


def oracle(a, b, limit):
    def clamp(v, lo, hi):
        return lo if v < lo else (hi if v > hi else v)

    def gt(x, y):
        return x > y

    def score(x, y):
        c = clamp(x, 2, limit)
        if gt(c, limit) and gt(y, 3):
            return c + y
        if x == y or y >= limit:
            return clamp(y + 1, 0, limit)
        return c + y

    p = (a, b) if gt(a, b) else (b, a)
    return clamp(score(*p) + score(b, a) + limit, 0, 1000)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--knot", required=True)
    ap.add_argument("--sc-cli", required=True)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--source", required=True)
    ap.add_argument("--recursive", required=True)
    args = ap.parse_args()
    out = pathlib.Path(args.dir)
    out.mkdir(parents=True, exist_ok=True)
    binary = out / "branch-helpers.lbm02sc"
    binary2 = out / "branch-helpers-again.lbm02sc"

    _, build = run_json([args.knot, "build", args.source, "--target", "lbm02-sc", "--out", str(binary), "--json"])
    _, build2 = run_json([args.knot, "build", args.source, "--target", "lbm02-sc", "--out", str(binary2), "--json"])
    assert build["ok"] and build2["ok"], (build, build2)
    assert build["binary_hash"] == build2["binary_hash"], "non-deterministic compile"
    assert build["semantic_contract_hash"] == build2["semantic_contract_hash"]

    rc, sv = run_json([args.sc_cli, "verify", str(binary)])
    assert rc == 0 and sv["accepted"], sv
    assert sv["module_hash"] == build["binary_hash"]
    assert sv["semantic_contract_hash"] == build["semantic_contract_hash"]
    assert sv["abi_version"] == 2

    checks = 0
    for a in (0, 1, 2, 3, 7, 12):
        for b in (0, 1, 2, 3, 7, 12):
            for limit in (1, 3, 7, 10):
                payload = json.dumps([a, b, limit])
                _, kr = run_json([args.knot, "run", str(binary), "--target", "lbm02-sc", "--input", payload, "--json"])
                _, sr = run_json([args.sc_cli, "run", str(binary), "--input", payload])
                expected = oracle(a, b, limit)
                assert kr["ok"] and sr["ok"], (payload, kr, sr)
                got = kr["outputs"][0]
                got = got["u64"] if isinstance(got, dict) else got
                sgot = sr["outputs"][0]
                sgot = sgot["u64"] if isinstance(sgot, dict) else sgot
                assert got == expected == sgot, (payload, got, expected, sgot)
                assert kr["evidence_digest"] == sr["evidence_digest"], "independent TCB evidence diverges"
                assert kr["evidence"]["abi_version"] == 2
                assert kr["evidence"]["status"] == "RETURNED"
                checks += 1

    rc, neg = run_json([args.knot, "check", args.recursive, "--target", "lbm02-sc", "--json"], allow_failure=True)
    assert rc == 1 and neg["ok"] is False, neg
    assert any(
        d["code"] == "K301" and "recursive call to `countdown`" in d["message"]
        for d in neg["diagnostics"]
    ), neg

    print(f"  E7: {checks} oracle checks, deterministic build, independent TCB match, recursion rejected")
    (out / "summary.json").write_text(json.dumps({
        "checks": checks,
        "binary_hash": build["binary_hash"],
        "semantic_contract_hash": build["semantic_contract_hash"],
        "recursion_rejected": True,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
