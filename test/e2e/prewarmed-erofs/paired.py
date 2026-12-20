#!/usr/bin/env python3
"""Collect each attempt from two dedicated daemon nodes into a new JSONL file."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys


def run(args):
    config = json.loads(args.config.read_text())
    if set(config) != {"A", "B", "common"}:
        raise ValueError("configuration needs A, B and common")
    for key in config:
        if not isinstance(config[key], list) or not all(
            isinstance(item, str) for item in config[key]
        ):
            raise ValueError("each configuration value must be an argv array")
    if not config["A"] or not config["B"] or config["A"] == config["B"]:
        raise ValueError("two distinct node commands required")
    schedule = []
    for i in range(1, 6 if args.instances == 100 else 2):
        temps = ["hot", "lower-hot", "cold"]
        if i % 2 == 0:
            temps.reverse()
        for j, temp in enumerate(temps):
            for arm in "AB" if (i - 1 + j) % 2 == 0 else "BA":
                schedule.append((i, temp, arm))
    with args.lock.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with args.output.open("x") as out:
            for i, temp, arm in schedule:
                cmd = (
                    config[arm]
                    + config["common"]
                    + [
                        "--arm",
                        arm,
                        "--cache",
                        temp,
                        "--round",
                        str(i),
                        "--instances",
                        str(args.instances),
                        "--output",
                        "-",
                    ]
                )
                try:
                    result = subprocess.run(cmd, stdout=subprocess.PIPE, timeout=900)
                    row = json.loads(result.stdout)
                    if (row["arm"], row["cache"], row["round"], row["n"]) != (
                        arm,
                        temp,
                        i,
                        args.instances,
                    ):
                        raise ValueError("unexpected cohort identity")
                    ok = result.returncode == 0 and row["ok"] and row["cleanup"]
                except (
                    OSError,
                    ValueError,
                    KeyError,
                    subprocess.TimeoutExpired,
                ) as err:
                    row = dict(
                        arm=arm,
                        cache=temp,
                        round=i,
                        n=args.instances,
                        ok=False,
                        error=type(err).__name__,
                    )
                    ok = False
                print(json.dumps(row, separators=(",", ":")), file=out, flush=True)
                os.fsync(out.fileno())
                print(i, temp, arm, "PASS" if ok else "FAIL", file=sys.stderr)
                if not ok:
                    return 1
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instances", type=int, choices=[1, 8, 32, 100], required=True)
    for flag in ("config", "lock", "output"):
        parser.add_argument("--" + flag, type=Path, required=True)
    raise SystemExit(run(parser.parse_args()))
