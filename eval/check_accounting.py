#!/usr/bin/env python3
"""
check_accounting.py — derive the session totals from the registered manifest.

The totals were hand-tallied twice and were wrong twice. This derives them from
`eval/session_accounting.json` and fails if the derived numbers disagree with
the `expected` block, so the arithmetic cannot rot silently again.

    python3 eval/check_accounting.py [--json]
"""

from __future__ import annotations

import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = REPO / "eval" / "session_accounting.json"


def derive(m: dict) -> dict:
    def sessions(b):
        return b["sessions"] if "sessions" in b else b["tasks"] * b["arms"]

    blocks = m["blocks"]
    by = {b["id"]: sessions(b) for b in blocks}
    cls = lambda c: sum(sessions(b) for b in blocks if b["class"] == c)
    conditional = sum(sessions(b) for b in blocks if b.get("conditional"))
    total = sum(by.values())
    return {"per_block": by,
            "maximum_total": total,
            "matrix_failure_total": total - conditional,
            "analyzed_behavioural": cls("analyzed"),
            "excluded_smoke": cls("excluded"),
            "unscored_probes": cls("unscored"),
            "conditional_sessions": conditional}


def main() -> int:
    m = json.loads(MANIFEST.read_text(encoding="utf-8"))
    d = derive(m)
    if "--json" in sys.argv:
        print(json.dumps(d, indent=2))
        return 0

    print("check-accounting")
    for k, v in d["per_block"].items():
        b = next(x for x in m["blocks"] if x["id"] == k)
        shape = (f"{b['tasks']} tasks x {b['arms']} arms"
                 if "tasks" in b else f"{b['sessions']} sessions")
        flag = "  (conditional)" if b.get("conditional") else ""
        print(f"  {k:22s} {shape:22s} = {v:3d}  [{b['class']}]{flag}")

    fails = []
    for key, want in m["expected"].items():
        got = d[key]
        mark = "OK  " if got == want else "FAIL"
        print(f"  {mark} {key:22s} derived={got:3d}  registered={want:3d}")
        if got != want:
            fails.append(f"{key}: derived {got}, manifest says {want}")

    parts = d["analyzed_behavioural"] + d["excluded_smoke"] + d["unscored_probes"]
    if parts != d["maximum_total"]:
        fails.append(f"class partition {parts} != maximum_total {d['maximum_total']}")
    else:
        print(f"  OK   partition             {d['analyzed_behavioural']} analyzed + "
              f"{d['excluded_smoke']} excluded + {d['unscored_probes']} unscored "
              f"= {d['maximum_total']}")

    for f in fails:
        print(f"  FAIL  {f}")
    print("check-accounting: totals derive correctly" if not fails
          else f"check-accounting: {len(fails)} mismatch(es)")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
