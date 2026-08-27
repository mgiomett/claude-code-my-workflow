#!/usr/bin/env python3
"""
check_settings_parity.py — the registered evaluation settings are exactly what
the evaluation-base commit will carry.

    python3 eval/check_settings_parity.py
    python3 eval/check_settings_parity.py --against /path/to/.claude/settings.json

Without `--against`, this asserts the **structural contract** on
`eval/settings.eval.json`. With it, it additionally compares **byte for byte**
against the `.claude/settings.json` intended for the evaluation-base commit.

The contract (see `eval/SETTINGS.md`):

    * strict JSON, an object;
    * no `_comment` or other `_`-prefixed pseudo-field — the file is parsed by a
      program, not read by a person;
    * exactly one hook event, `InstructionsLoaded`, with exactly one command;
    * that command invokes `check-instructions-loaded.py --record`;
    * no `permissions` block at all, so in particular no `defaultMode` and no
      `bypassPermissions`;
    * no other top-level key.

Exit 0 = contract holds (and, with `--against`, parity holds). Exit 1 = it does
not. Exit 2 = the `--against` file does not exist yet, which is the expected
state until the evaluation-base commit is created; that is reported, not passed.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
CANONICAL = REPO / "eval" / "settings.eval.json"
ALLOWED_TOP = {"hooks"}
EXPECTED_COMMAND = (
    'python3 "$CLAUDE_PROJECT_DIR"/scripts/check-instructions-loaded.py --record'
)


def contract(path: pathlib.Path) -> list[str]:
    problems: list[str] = []
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError) as e:
        return [f"{path} is not strict JSON: {e}"]

    if not isinstance(data, dict):
        return [f"{path} must be a JSON object, got {type(data).__name__}"]

    pseudo = sorted(k for k in data if k.startswith("_"))
    if pseudo:
        problems.append(f"pseudo-field(s) {pseudo} — the machine-consumed "
                        f"settings file must carry no prose; put it in SETTINGS.md")
    extra = sorted(set(data) - ALLOWED_TOP - set(pseudo))
    if extra:
        problems.append(f"unexpected top-level key(s) {extra}; allowed: "
                        f"{sorted(ALLOWED_TOP)}")
    if "permissions" in data:
        problems.append("a `permissions` block is present; the evaluation base "
                        "must declare none, so that no defaultMode and in "
                        "particular no bypassPermissions can apply")

    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        problems.append("`hooks` must be an object")
        return problems
    events = sorted(hooks)
    if events != ["InstructionsLoaded"]:
        problems.append(f"exactly one hook event is allowed "
                        f"(InstructionsLoaded); found {events}")
        return problems

    groups = hooks["InstructionsLoaded"]
    if not isinstance(groups, list) or len(groups) != 1:
        problems.append("InstructionsLoaded must declare exactly one hook group")
        return problems
    inner = groups[0].get("hooks") if isinstance(groups[0], dict) else None
    if not isinstance(inner, list) or len(inner) != 1:
        problems.append("the hook group must declare exactly one command")
        return problems
    h = inner[0]
    if not isinstance(h, dict) or h.get("type") != "command":
        problems.append("the hook must be of type `command`")
    elif h.get("command") != EXPECTED_COMMAND:
        problems.append(f"hook command differs from the registered one\n"
                        f"        expected: {EXPECTED_COMMAND}\n"
                        f"        found   : {h.get('command')!r}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--against", default=None,
                    help="the .claude/settings.json intended for the "
                         "evaluation-base commit; compared byte for byte")
    a = ap.parse_args()

    print("check-settings-parity")
    print(f"  canonical : {CANONICAL.relative_to(REPO)}")
    problems = contract(CANONICAL)

    if a.against:
        other = pathlib.Path(a.against)
        if not other.exists():
            print(f"  against   : {other}  — DOES NOT EXIST")
            for p in problems:
                print(f"  FAIL  {p}")
            print("check-settings-parity: the evaluation-base .claude/settings.json "
                  "has not been created yet; parity is deferred, not passed.")
            return 2 if not problems else 1
        same = other.read_bytes() == CANONICAL.read_bytes()
        print(f"  against   : {other}  (byte-identical: {same})")
        if not same:
            problems.append(f"{other} is not byte-identical to {CANONICAL.name}; "
                            f"the evaluation-base commit must carry the "
                            f"registered file verbatim, never a copy that drifted")
    else:
        print("  against   : (not given — structural contract only; the "
              "evaluation-base commit does not exist yet)")

    for p in problems:
        print(f"  FAIL  {p}")
    print("check-settings-parity: contract holds" if not problems
          else f"check-settings-parity: {len(problems)} problem(s)")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
