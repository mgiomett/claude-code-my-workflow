#!/usr/bin/env python3
"""
probe_settle.py — wait for the SOURCE InstructionsLoaded log to settle.

    python3 eval/probe_settle.py --log <path> --settle 5 --ceiling 120

Exit 0 = settled and every line parses. Exit 3 = VOID, with a reason code.

WHY THE SOURCE AND NOT A COPY
    The `InstructionsLoaded` hook runs ASYNCHRONOUSLY, so events can still be
    written after the Claude process exits. The previous runner copied the log
    the moment the process ended and then settled the copy -- but a copy cannot
    observe a later write to the source. A late final event would simply have
    been missed, and the run scored against a truncated set.

    So the source is polled until it exists and its size has been unchanged for
    the settlement interval, and only then copied. Absence, a ceiling timeout,
    continued growth, or a malformed line is VOID.
"""
from __future__ import annotations
import argparse, json, pathlib, sys, time

OK, VOID = 0, 3


def settle(src: pathlib.Path, settle_s: float, ceiling_s: float,
           sleep=time.sleep, now=time.time) -> tuple[int, str]:
    deadline = now() + ceiling_s
    last, stable_since = -1, None
    while now() < deadline:
        size = src.stat().st_size if src.exists() else -1
        if size != last:
            last, stable_since = size, now()
        elif size >= 0 and stable_since is not None and now() - stable_since >= settle_s:
            for n, line in enumerate(src.read_text(encoding="utf-8").splitlines(), 1):
                if line.strip():
                    try:
                        json.loads(line)
                    except json.JSONDecodeError:
                        return VOID, f"LOG_MALFORMED: line {n} of the source log is not JSON"
            return OK, f"SETTLED: {size} bytes, unchanged for {settle_s}s"
        sleep(0.05)
    if last < 0:
        return VOID, "LOG_ABSENT: the source log never appeared"
    return VOID, f"LOG_UNSETTLED: still changing after {ceiling_s}s (last size {last})"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--settle", type=float, default=5.0)
    ap.add_argument("--ceiling", type=float, default=120.0)
    a = ap.parse_args()
    rc, msg = settle(pathlib.Path(a.log), a.settle, a.ceiling)
    print(msg)
    return rc


if __name__ == "__main__":
    sys.exit(main())
