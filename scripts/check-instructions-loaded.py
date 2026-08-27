#!/usr/bin/env python3
"""
check-instructions-loaded.py — product-level oracle for rule scoping.

`check-rule-scoping.py` reimplements Claude Code's frontmatter predicate; a
reimplementation can drift from the binary it models. This script instead reads
what the harness itself reports: the **`InstructionsLoaded`** hook, which fires
when a `CLAUDE.md` or `.claude/rules/*.md` file is loaded into context — at
session start and when files are lazily loaded during a session — carrying
`file_path`, `memory_type`, `load_reason` and `trigger_file_path`.

PROFILE-DRIVEN, SO IT CAN SCORE BOTH ARMS
    The expected state is an external JSON profile, never a constant in this
    file. An earlier version hardcoded `meta-governance.md` into the startup
    set, which would have rejected the X1 treatment **by construction** — the
    treatment's entire point is that meta-governance stops loading at startup.

    **This verifier is byte-identical across arms. Only `--profile` differs.**

    eval/profiles/production.json    production after R4(a)
    eval/profiles/x1-baseline.json   X1 control
    eval/profiles/x1-treatment.json  X1 treatment

PROFILE SCHEMA
    {
      "schema_version": "1.0.0",
      "profile_id":  "<id>",
      "description": "<prose>",
      "rules_dir":   ".claude/rules",
      "startup":     {"required": [...], "forbidden": [...]},
      "unconditional": {"<rule.md>": "<non-empty rationale>", ...},
      "triggers": {
        "<repo-relative trigger path>": {"required": [...], "forbidden": [...]}
      }
    }

    `startup.required` is compared as an EXACT SET, not a subset. Each trigger's
    `required` is likewise exact, scoped to events whose resolved
    `trigger_file_path` equals that trigger.

SCORING
    * events are filtered to files resolving under <worktree>/.claude/rules/;
    * startup = events with load_reason != "path_glob_match";
    * lazy    = events with load_reason == "path_glob_match", bucketed by the
      EXACT resolved trigger_file_path;
    * FAIL on a missing, unexpected, or forbidden rule in any tested phase;
    * VOID (exit 3) on an empty log, an unsettled/timed-out log, or a malformed
      event. **An empty event set is never success.**

OUT-OF-WORKTREE EVENTS — documented rule
    An event whose `file_path` resolves outside the tested worktree is IGNORED,
    not failed: a user-scope `~/.claude/rules/` file is a legitimate part of the
    operator's environment and says nothing about the repo under test. Ignored
    events are counted and reported so the exclusion is visible. An event that
    is *malformed* (missing `file_path`, unparseable JSON) is VOID, because it
    means the instrument itself is unreliable.

USAGE
    # 1. register the hook in the tested worktree's .claude/settings.json:
    #    "InstructionsLoaded": [{"hooks":[{"type":"command","command":
    #      "python3 \\"$CLAUDE_PROJECT_DIR\\"/scripts/check-instructions-loaded.py --record"}]}]
    # 2. fresh session; read the trigger file(s); exit
    python3 scripts/check-instructions-loaded.py --verify --profile eval/profiles/production.json
    python3 scripts/check-instructions-loaded.py --reset
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import time

REPO = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_PROFILE = REPO / "eval" / "profiles" / "production.json"
DEFAULT_LOG = REPO / ".claude" / "state" / "instructions-loaded.jsonl"

VOID, FAIL, OK = 3, 1, 0
REQUIRED_PROFILE_KEYS = ("schema_version", "profile_id", "rules_dir",
                         "startup", "unconditional", "triggers")


class Void(Exception):
    pass


def load_profile(path: pathlib.Path) -> dict:
    try:
        p = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise Void(f"profile unreadable: {e}")
    missing = [k for k in REQUIRED_PROFILE_KEYS if k not in p]
    if missing:
        raise Void(f"profile missing keys: {missing}")
    for k in ("required", "forbidden"):
        if not isinstance(p["startup"].get(k), list):
            raise Void(f"profile startup.{k} must be a list")
    for name, rat in p["unconditional"].items():
        if not isinstance(rat, str) or not rat.strip():
            raise Void(f"profile unconditional[{name}] needs a non-empty rationale")
    for trig, spec in p["triggers"].items():
        for k in ("required", "forbidden"):
            if not isinstance(spec.get(k), list):
                raise Void(f"profile triggers[{trig}].{k} must be a list")
    return p


def record(log: pathlib.Path) -> int:
    """Hook mode: append the event. Never block, never fail the tool call."""
    try:
        payload = json.load(sys.stdin)
    except Exception:
        payload = {"_unparsed": True}
    payload["_recorded_at"] = time.time()
    try:
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload) + "\n")
    except OSError:
        pass
    return 0


def settled(path: pathlib.Path, settle: float, timeout: float) -> bool:
    """Wait until size stops changing. False on timeout => VOID."""
    deadline = time.time() + timeout
    last, stable_since = -1, None
    while time.time() < deadline:
        size = path.stat().st_size if path.exists() else -1
        if size != last:
            last, stable_since = size, time.time()
        elif stable_since and time.time() - stable_since >= settle:
            return True
        time.sleep(0.05)
    return False


def classify(events: list[dict], worktree: pathlib.Path, rules_dir: str):
    """-> (startup:set, lazy:{trigger:set}, ignored:int). Raises Void."""
    rules_root = (worktree / rules_dir).resolve()
    startup, lazy, ignored = set(), {}, 0
    for e in events:
        if e.get("_unparsed"):
            raise Void("log contains an unparseable hook payload")
        fp = e.get("file_path")
        if not isinstance(fp, str) or not fp:
            raise Void(f"event missing file_path: {json.dumps(e)[:120]}")
        try:
            rp = pathlib.Path(fp).resolve()
        except OSError as ex:
            raise Void(f"unresolvable file_path {fp!r}: {ex}")
        if not rp.is_relative_to(rules_root):
            ignored += 1                       # documented: ignore, do not fail
            continue
        if rp.suffix != ".md":
            ignored += 1
            continue
        if e.get("load_reason") == "path_glob_match":
            tfp = e.get("trigger_file_path")
            if not isinstance(tfp, str) or not tfp:
                raise Void(f"path_glob_match event without trigger_file_path: {rp.name}")
            key = str(pathlib.Path(tfp).resolve())
            lazy.setdefault(key, set()).add(rp.name)
        else:
            startup.add(rp.name)
    return startup, lazy, ignored


def verify(log: pathlib.Path, profile: dict, worktree: pathlib.Path,
           settle: float, timeout: float) -> int:
    if not log.exists():
        print("VOID: no event log. Was the InstructionsLoaded hook registered "
              "and a fresh session run?", file=sys.stderr)
        return VOID
    if not settled(log, settle, timeout):
        print(f"VOID: log still growing after {timeout}s. An unsettled log is "
              f"never scored as a pass.", file=sys.stderr)
        return VOID

    events = []
    for i, line in enumerate(log.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            print(f"VOID: malformed JSON on log line {i}", file=sys.stderr)
            return VOID
    if not events:
        print("VOID: log settled but empty. An empty event set is not success.",
              file=sys.stderr)
        return VOID

    try:
        startup, lazy, ignored = classify(events, worktree, profile["rules_dir"])
    except Void as e:
        print(f"VOID: {e}", file=sys.stderr)
        return VOID

    if not startup and not lazy:
        print("VOID: no in-worktree rule events after filtering "
              f"({ignored} ignored). Expected at least the startup set.",
              file=sys.stderr)
        return VOID

    fails = []
    exp = set(profile["startup"]["required"])
    if startup != exp:                                        # EXACT set
        fails.append(f"startup set mismatch\n        missing:    {sorted(exp - startup)}"
                     f"\n        unexpected: {sorted(startup - exp)}")
    forb = set(profile["startup"]["forbidden"]) & startup
    if forb:
        fails.append(f"forbidden at startup but present: {sorted(forb)}")

    for trig, spec in profile["triggers"].items():
        key = str((worktree / trig).resolve())
        got = lazy.get(key)
        if got is None:
            fails.append(f"trigger {trig}: no path_glob_match events recorded for it "
                         f"(seen triggers: {sorted(pathlib.Path(k).name for k in lazy)})")
            continue
        want = set(spec["required"])
        if got != want:                                       # EXACT set
            fails.append(f"trigger {trig}: set mismatch"
                         f"\n        missing:    {sorted(want - got)}"
                         f"\n        unexpected: {sorted(got - want)}")
        bad = set(spec["forbidden"]) & got
        if bad:
            fails.append(f"trigger {trig}: forbidden rules loaded: {sorted(bad)}")

    print("check-instructions-loaded")
    print(f"  profile            : {profile['profile_id']}")
    print(f"  worktree           : {worktree}")
    print(f"  events / ignored   : {len(events)} / {ignored}")
    print(f"  startup            : {sorted(startup)}")
    for k, v in sorted(lazy.items()):
        print(f"  lazy [{pathlib.Path(k).name}] : {sorted(v)}")
    for f in fails:
        print(f"  FAIL  {f}")
    print("check-instructions-loaded: all checks pass" if not fails
          else f"check-instructions-loaded: {len(fails)} failure(s)")
    return OK if not fails else FAIL


def main() -> int:
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--record", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--reset", action="store_true")
    ap.add_argument("--profile", default=str(DEFAULT_PROFILE))
    ap.add_argument("--log", default=str(DEFAULT_LOG))
    ap.add_argument("--worktree", default=str(REPO))
    ap.add_argument("--settle", type=float, default=2.0)
    ap.add_argument("--timeout", type=float, default=30.0)
    a = ap.parse_args()
    log = pathlib.Path(a.log)

    if a.record:
        return record(log)
    if a.reset:
        log.unlink(missing_ok=True)
        print(f"cleared {log}")
        return OK
    if a.verify:
        try:
            profile = load_profile(pathlib.Path(a.profile))
        except Void as e:
            print(f"VOID: {e}", file=sys.stderr)
            return VOID
        return verify(log, profile, pathlib.Path(a.worktree).resolve(),
                      a.settle, a.timeout)
    ap.print_help()
    return OK


if __name__ == "__main__":
    sys.exit(main())
