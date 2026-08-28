#!/usr/bin/env python3
"""
diagnostic_classify.py — record what a Tranche-1 run observed. Nothing more.

    python3 eval/diagnostic_classify.py --log <instructions-loaded.jsonl> \
        --worktree <dir> [--run-label r1] [--out <file>]

Exit 0 whenever the log parses. **There is no pass and no fail here.**

WHY THIS IS DELIBERATELY DUMB
    Tranche 1 is exploratory. Its job is to report the raw observation so a human
    can compare it against the confirmatory production probe — not to reach a
    verdict. So this module:

      * records the COMPLETE raw event sequence, in order, unmodified;
      * groups the loaded rules by phase and by exact resolved trigger;
      * emits no verdict, no PASS, no FAIL, no score;
      * compares against NO registered expected set;
      * interprets nothing.

    In particular it must never be mistaken for `check-instructions-loaded.py`.
    That verifier scores a confirmatory probe against a registered profile and
    can produce a PASS that unlocks the X1 arms. This produces a description.
    A diagnostic observation cannot become confirmatory evidence by being
    formatted like it, so the output carries an explicit
    `"confirmatory": false` marker.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys


def classify(log: pathlib.Path, worktree: pathlib.Path,
             run_label: str = "") -> dict:
    events: list[dict] = []
    for i, line in enumerate(log.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError as e:
            raise SystemExit(f"malformed log line {i}: {e}")

    def rel(p: str | None) -> str | None:
        if not p:
            return None
        try:
            return str(pathlib.Path(p).resolve().relative_to(worktree.resolve()))
        except (ValueError, OSError):
            return p

    raw, startup, lazy, non_rule = [], [], {}, []
    rules_root = (worktree / ".claude" / "rules").resolve()
    for e in events:
        fp = e.get("file_path")
        reason = e.get("load_reason")
        trig = e.get("trigger_file_path")
        raw.append({"file_path": rel(fp), "load_reason": reason,
                    "trigger_file_path": rel(trig)})
        name = pathlib.Path(fp).name if fp else None
        try:
            inside = pathlib.Path(fp).resolve().is_relative_to(rules_root) if fp else False
        except OSError:
            inside = False
        if not inside or not (fp or "").endswith(".md"):
            non_rule.append(rel(fp))
            continue
        if reason == "path_glob_match":
            lazy.setdefault(rel(trig), []).append(name)
        else:
            startup.append(name)

    return {
        "confirmatory": False,
        "note": ("EXPLORATORY observation from diagnostic Tranche 1. No verdict "
                 "is computed and no registered expected set is consulted. This "
                 "cannot be scored, cannot produce a PASS, and cannot unlock the "
                 "X1 arms."),
        "run_label": run_label,
        "worktree": str(worktree),
        "event_count": len(events),
        "raw_event_sequence": raw,
        "observed_startup_rules": sorted(startup),
        "observed_lazy_rules_by_trigger": {k: sorted(v) for k, v in sorted(lazy.items())},
        "observed_non_rule_events": non_rule,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--worktree", required=True)
    ap.add_argument("--run-label", default="")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    result = classify(pathlib.Path(a.log), pathlib.Path(a.worktree), a.run_label)
    text = json.dumps(result, indent=2)
    if a.out:
        pathlib.Path(a.out).write_text(text + "\n")
    print(f"diagnostic-classify [{a.run_label or 'run'}]  "
          f"{result['event_count']} events  (no verdict computed)")
    print(f"  startup ({len(result['observed_startup_rules'])}): "
          f"{result['observed_startup_rules']}")
    for trig, rules in result["observed_lazy_rules_by_trigger"].items():
        print(f"  lazy [{trig}] ({len(rules)}): {rules}")
    if result["observed_non_rule_events"]:
        print(f"  non-rule: {result['observed_non_rule_events']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
