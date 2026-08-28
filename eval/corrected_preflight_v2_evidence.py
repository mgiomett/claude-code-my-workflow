#!/usr/bin/env python3
"""
corrected_preflight_v2_evidence.py — re-derive observed sets the verifier's way.

    python3 eval/corrected_preflight_v2_evidence.py --log L --worktree WT [--out F]

Exit 0 = the log classifies cleanly. Exit 3 = VOID.

The runner previously projected observed sets with a bespoke loop that treated
EVERY non-`path_glob_match` event as a startup rule. On a real 14-event log that
counts `CLAUDE.md` as a sixth startup rule, so the receipt's evidence did not
represent the verifier's five-rule startup set.

Classification is therefore delegated to `check-instructions-loaded.py`'s own
`classify()`, imported and called unchanged, which applies the strict
contamination and malformed-event rules and separates non-rule events. Its
scoring half, `verify()`, is deliberately NOT used: the unchanged verifier
remains the sole PASS/FAIL scorer, and this module only describes.
"""
from __future__ import annotations
import argparse, importlib.util, json, pathlib, sys

OK, VOID = 0, 3
REPO = pathlib.Path(__file__).resolve().parent.parent
VERIFIER = REPO / "scripts" / "check-instructions-loaded.py"


class Invalid(Exception):
    pass


def _cil():
    spec = importlib.util.spec_from_file_location("_cil_ev", VERIFIER)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def derive(log: pathlib.Path, worktree: pathlib.Path) -> dict:
    if not log.is_file():
        raise Invalid(f"LOG_ABSENT: {log}")
    events = []
    for i, line in enumerate(log.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError as e:
            raise Invalid(f"LOG_MALFORMED: line {i}: {e}")
        if not isinstance(o, dict):
            raise Invalid(f"LOG_MALFORMED: line {i} is not a JSON object")
        events.append(o)
    if not events:
        raise Invalid("LOG_EMPTY: an empty event set is not evidence")
    cil = _cil()
    try:
        startup, lazy, non_rule = cil.classify(events, worktree.resolve(), ".claude/rules")
    except cil.Void as e:
        raise Invalid(str(e))

    def rel(k: str) -> str:
        try:
            return str(pathlib.Path(k).relative_to(worktree.resolve()))
        except ValueError:
            return k

    return {"startup": sorted(startup),
            "lazy_by_trigger": {rel(k): sorted(v) for k, v in sorted(lazy.items())},
            "non_rule_event_count": non_rule,
            "event_count": len(events)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--worktree", required=True)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    try:
        d = derive(pathlib.Path(a.log), pathlib.Path(a.worktree))
    except Invalid as e:
        print(f"VOID: {e}", file=sys.stderr)
        return VOID
    text = json.dumps(d, sort_keys=True, separators=(",", ":")) + "\n"
    if a.out:
        pathlib.Path(a.out).write_text(text)
    else:
        sys.stdout.write(text)
    return OK


if __name__ == "__main__":
    sys.exit(main())
