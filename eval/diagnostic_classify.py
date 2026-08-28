#!/usr/bin/env python3
"""
diagnostic_classify.py — record what a Tranche-1 run observed, and refuse to
record an observation that cannot be trusted.

    python3 eval/diagnostic_classify.py --log <instructions-loaded.jsonl> \
        --worktree <dir> [--run-label r1] [--out <file>]

Exit 0 = the event set is valid and the observation was recorded.
Exit 3 = VOID, with a mechanical reason. **Nothing is written on Void.**

STRICT VALIDATION, BORROWED NOT REIMPLEMENTED
    An earlier version of this file accepted an empty log, an out-of-worktree
    rule event, a `path_glob_match` with no `trigger_file_path`, and an event
    with no `file_path` — every one of which it would have "recorded" as a
    finding. An exploratory instrument that cannot tell a broken log from a real
    observation produces nothing worth reporting.

    The validation is therefore **delegated to `check-instructions-loaded.py`'s
    own `classify()`**, imported and called unchanged. That function already
    encodes the contamination and malformed-event rules the confirmatory probe
    relies on, and reusing it means the diagnostic cannot drift into a weaker
    approximation wearing the same name. Its bytes are not modified.

        empty event sequence                    VOID
        malformed / non-object payload          VOID
        missing or unresolvable file_path       VOID
        rule from outside the worktree          VOID (contamination)
        path_glob_match without a trigger       VOID
        trigger outside the worktree, including
          `../` traversal and symlink escape    VOID (contamination)
        legitimate non-rule events              retained and reported

    What is NOT borrowed is the scoring. `check-instructions-loaded.py`'s
    `verify()` compares against a registered profile and can produce a PASS that
    unlocks the X1 arms. Only `classify()` — the validation half — is used here.

WHAT IS RECORDED
    `raw_event_sequence` holds the **complete parsed event objects**, every
    original field and value, in order, unmodified. Nothing is dropped and no
    path is rewritten. The earlier version kept three fields and normalised the
    paths while calling the result raw, which was simply untrue.

    Convenience views live in separately named `derived_*` fields, so a reader
    can never mistake a projection for the source.

    `instructions-loaded.jsonl`, copied byte-for-byte from the settled source
    log, remains the authoritative artifact; this file is a reading of it.

NO VERDICT
    No PASS, no FAIL, no score, no comparison against any registered expected
    set. Tranche 1 reports what happened. The output carries
    `"confirmatory": false` so a description is never mistaken for evidence.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import pathlib
import sys

OK, VOID = 0, 3
REPO = pathlib.Path(__file__).resolve().parent.parent
VERIFIER = REPO / "scripts" / "check-instructions-loaded.py"


def _load_verifier():
    """Import the verifier module without altering it. Its filename has hyphens,
    so it cannot be imported by name."""
    spec = importlib.util.spec_from_file_location("_cil", VERIFIER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Invalid(Exception):
    """The event set cannot be trusted, so no observation is recorded."""


def read_events(log: pathlib.Path) -> list[dict]:
    if not log.is_file():
        raise Invalid(f"LOG_ABSENT: no event log at {log}")
    events: list[dict] = []
    for i, line in enumerate(log.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as e:
            raise Invalid(f"LOG_MALFORMED: line {i} is not JSON ({e})")
        if not isinstance(obj, dict):
            raise Invalid(f"LOG_MALFORMED: line {i} is {type(obj).__name__}, "
                          f"not a JSON object")
        events.append(obj)
    if not events:
        raise Invalid("LOG_EMPTY: the event sequence is empty. An empty set is "
                      "not an observation.")
    return events


def classify(log: pathlib.Path, worktree: pathlib.Path,
             run_label: str = "") -> dict:
    events = read_events(log)
    cil = _load_verifier()

    # The verifier's own validation, unchanged. It raises Void on every
    # contamination and malformed-event condition.
    try:
        startup, lazy, non_rule = cil.classify(events, worktree.resolve(),
                                               ".claude/rules")
    except cil.Void as e:
        raise Invalid(str(e))

    def rel(p: str | None) -> str | None:
        if not p:
            return None
        try:
            return str(pathlib.Path(p).resolve().relative_to(worktree.resolve()))
        except (ValueError, OSError):
            return p

    return {
        "confirmatory": False,
        "note": ("EXPLORATORY observation from diagnostic Tranche 1. No verdict "
                 "is computed and no registered expected set is consulted. This "
                 "cannot be scored, cannot produce a PASS receipt, and cannot "
                 "unlock the X1 arms."),
        "source_artifact": ("instructions-loaded.jsonl, copied byte-for-byte from "
                            "the settled source log; it is authoritative and this "
                            "file is a reading of it"),
        "validation": ("event set validated by check-instructions-loaded.py's own "
                       "classify(); its scoring half, verify(), is deliberately "
                       "not used"),
        "run_label": run_label,
        "worktree": str(worktree),
        "event_count": len(events),
        # COMPLETE parsed objects, every field, every value, in order, unmodified.
        "raw_event_sequence": events,
        # Convenience projections, named so they cannot be mistaken for the raw set.
        "derived_startup_rules": sorted(startup),
        "derived_lazy_rules_by_trigger": {rel(k): sorted(v) for k, v in sorted(lazy.items())},
        "derived_non_rule_event_count": non_rule,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--worktree", required=True)
    ap.add_argument("--run-label", default="")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    try:
        result = classify(pathlib.Path(a.log), pathlib.Path(a.worktree), a.run_label)
    except Invalid as e:
        print(f"VOID: {e}", file=sys.stderr)
        print("diagnostic-classify: the observation is not recorded", file=sys.stderr)
        return VOID

    if a.out:
        pathlib.Path(a.out).write_text(json.dumps(result, indent=2) + "\n")
    print(f"diagnostic-classify [{a.run_label or 'run'}]  "
          f"{result['event_count']} events  (no verdict computed)")
    print(f"  startup ({len(result['derived_startup_rules'])}): "
          f"{result['derived_startup_rules']}")
    for trig, rules in result["derived_lazy_rules_by_trigger"].items():
        print(f"  lazy [{trig}] ({len(rules)}): {rules}")
    if result["derived_non_rule_event_count"]:
        print(f"  non-rule events: {result['derived_non_rule_event_count']}")
    return OK


if __name__ == "__main__":
    sys.exit(main())
