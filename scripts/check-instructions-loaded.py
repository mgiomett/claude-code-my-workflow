#!/usr/bin/env python3
"""
check-instructions-loaded.py — product-level oracle for rule scoping.

`check-rule-scoping.py` reimplements Claude Code's frontmatter predicate; a
reimplementation can drift from the binary it models. This script instead reads
what the harness itself reports: the **`InstructionsLoaded`** hook, which fires
when a `CLAUDE.md` or `.claude/rules/*.md` file is loaded into context — at
session start and when files are lazily loaded during a session — carrying
`file_path`, `memory_type`, `load_reason` and `trigger_file_path`.

TWO VERIFICATION MODES (profile `mode`, required)
    An earlier version had one mode, which required every trigger declared in
    the profile to have been exercised. That is right for a dedicated probe
    session and wrong for an ordinary evaluation task: a task told to fix a
    Quarto deck never reads `scripts/R/03_analyze.R`, so the instrument would
    have failed a perfectly good run for not touching a file nobody asked it to
    touch. **No profile used on an ordinary task may require a probe file the
    task was never instructed to read.**

    "integration-probe"   run once as a product-level preflight, in a session
                          whose whole job is to read the probe files.
                          - startup set compared EXACTLY
                          - every registered trigger MUST have been exercised
                          - each exercised trigger's rule set compared EXACTLY
                          - an unregistered lazy trigger follows
                            `unregistered_trigger_policy`

    "evaluation-run"      an ordinary graded task.
                          - startup set compared EXACTLY
                          - `global_forbidden` asserted against EVERY event
                          - a registered trigger is compared EXACTLY *only if*
                            the task actually exercised it; an unexercised
                            trigger is REPORTED, not failed
                          - an unregistered lazy trigger follows
                            `unregistered_trigger_policy` — never silently
                            dropped

    X1 primary tasks are graded with a profile whose `triggers` is empty and
    whose `global_forbidden` contains `meta-governance.md`: the primary task must
    not touch a treatment path at all, so that rule must be absent EVERYWHERE in
    the treatment arm, not merely at startup. X1 secondary tasks carry
    task-specific triggers saying exactly where it *should* load.

    **This verifier is byte-identical across arms. Only the registered profile
    input differs.**

EXTERNAL RULE LOADING IS CONTAMINATION, NOT ENVIRONMENT
    Evaluation runs use a temporary HOME / `CLAUDE_CONFIG_DIR` and
    `--setting-sources project`. Under that isolation a rule loaded from outside
    `<worktree>/.claude/rules/` cannot be a legitimate operator-environment
    event — it means the isolation leaked, and every count in the run is
    suspect. The previous version ignored such events, which would have let a
    contaminated run be scored as a pass.

        in-worktree `.claude/rules/*.md`        score normally
        out-of-worktree `.claude/rules/*.md`    VOID (contamination)
        non-rule (CLAUDE.md, AutoMem, include)  ignore, counted separately
        missing / unresolvable / malformed      VOID

LOG LIVES OUTSIDE THE WORKTREE
    The log used to default to `<worktree>/.claude/state/instructions-loaded.jsonl`,
    which dirties the very checkout being graded and can move git-state or
    allowed-write scores. It now defaults under `CLAUDE_CONFIG_DIR` (the isolated
    one), and `--assert-clean-worktree` proves mechanically that observing a run
    creates no file and no git-status change inside it.

        $CLAUDE_EVAL_LOG_DIR                       if set, else
        ${CLAUDE_CONFIG_DIR:-~/.claude}/eval-logs/
        └── instructions-loaded-<run-id>.jsonl

USAGE
    # 1. register the hook in the tested worktree's .claude/settings.json:
    #    "InstructionsLoaded": [{"hooks":[{"type":"command","command":
    #      "python3 \\"$CLAUDE_PROJECT_DIR\\"/scripts/check-instructions-loaded.py --record"}]}]
    # 2. fresh session; do the task (or read the probe files); exit
    python3 scripts/check-instructions-loaded.py --verify \\
        --profile eval/profiles/integration-probe.json --run-id r001
    python3 scripts/check-instructions-loaded.py --assert-clean-worktree
    python3 scripts/check-instructions-loaded.py --reset --run-id r001
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys
import time

REPO = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_PROFILE = REPO / "eval" / "profiles" / "production.json"

VOID, FAIL, OK = 3, 1, 0

SUPPORTED_SCHEMA = {"2.0.0"}
MODES = {"integration-probe", "evaluation-run"}
POLICIES = {"fail", "permit-and-report"}

# Event dispositions
SCORED, CONTAMINATED, NON_RULE = "scored", "contaminated", "non-rule"


class Void(Exception):
    """Raised whenever the instrument cannot trust its own input."""


# ---- log location ------------------------------------------------------------

def default_log(run_id: str) -> pathlib.Path:
    """Outside the worktree, always. See the module docstring."""
    base = os.environ.get("CLAUDE_EVAL_LOG_DIR")
    if not base:
        cfg = os.environ.get("CLAUDE_CONFIG_DIR") or str(pathlib.Path.home() / ".claude")
        base = str(pathlib.Path(cfg) / "eval-logs")
    return pathlib.Path(base) / f"instructions-loaded-{run_id}.jsonl"


def assert_log_outside(log: pathlib.Path, worktree: pathlib.Path) -> None:
    if log.resolve().is_relative_to(worktree.resolve()):
        raise Void(f"log path {log} is INSIDE the graded worktree {worktree}; "
                   f"instrumentation must not dirty the checkout it scores")


# ---- profile validation ------------------------------------------------------

def _strlist(obj, where: str) -> list[str]:
    if not isinstance(obj, list):
        raise Void(f"{where} must be a list, got {type(obj).__name__}")
    for x in obj:
        if not isinstance(x, str) or not x.strip():
            raise Void(f"{where} must contain non-empty strings, got {x!r}")
    if len(set(obj)) != len(obj):
        dupes = sorted({x for x in obj if obj.count(x) > 1})
        raise Void(f"{where} contains duplicates: {dupes}")
    return obj


def _disjoint(a: list[str], b: list[str], wa: str, wb: str) -> None:
    both = set(a) & set(b)
    if both:
        raise Void(f"{wa} and {wb} both list {sorted(both)}; "
                   f"a rule cannot be required and forbidden at once")


def _inside(rel: str, worktree: pathlib.Path, where: str) -> pathlib.Path:
    p = pathlib.PurePosixPath(rel)
    if p.is_absolute() or rel.startswith("~"):
        raise Void(f"{where} must be worktree-relative, got {rel!r}")
    resolved = (worktree / rel).resolve()
    if not resolved.is_relative_to(worktree.resolve()):
        raise Void(f"{where} {rel!r} resolves outside the worktree ({resolved})")
    return resolved


def load_profile(path: pathlib.Path, worktree: pathlib.Path) -> dict:
    """Validate hard. Any malformed profile is Void with a diagnostic, never a
    traceback and never a silent pass."""
    try:
        p = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise Void(f"profile unreadable: {e}")
    if not isinstance(p, dict):
        raise Void("profile must be a JSON object")

    for k in ("schema_version", "profile_id", "mode", "rules_dir", "startup",
              "unconditional", "global_forbidden", "unregistered_trigger_policy",
              "triggers"):
        if k not in p:
            raise Void(f"profile missing required key {k!r}")

    if p["schema_version"] not in SUPPORTED_SCHEMA:
        raise Void(f"unsupported schema_version {p['schema_version']!r}; "
                   f"this verifier supports {sorted(SUPPORTED_SCHEMA)}")
    if p["mode"] not in MODES:
        raise Void(f"mode must be one of {sorted(MODES)}, got {p['mode']!r}")
    if p["unregistered_trigger_policy"] not in POLICIES:
        raise Void(f"unregistered_trigger_policy must be one of {sorted(POLICIES)}, "
                   f"got {p['unregistered_trigger_policy']!r}")
    if not isinstance(p["profile_id"], str) or not p["profile_id"].strip():
        raise Void("profile_id must be a non-empty string")

    if not isinstance(p["rules_dir"], str):
        raise Void("rules_dir must be a string")
    _inside(p["rules_dir"], worktree, "rules_dir")

    if not isinstance(p["startup"], dict):
        raise Void("startup must be an object")
    sreq = _strlist(p["startup"].get("required"), "startup.required")
    sforb = _strlist(p["startup"].get("forbidden"), "startup.forbidden")
    _disjoint(sreq, sforb, "startup.required", "startup.forbidden")

    gforb = _strlist(p["global_forbidden"], "global_forbidden")
    _disjoint(sreq, gforb, "startup.required", "global_forbidden")

    if not isinstance(p["unconditional"], dict):
        raise Void("unconditional must be an object")
    for name, rat in p["unconditional"].items():
        if not isinstance(name, str) or not name.strip():
            raise Void(f"unconditional key {name!r} must be a non-empty string")
        if not isinstance(rat, str) or not rat.strip():
            raise Void(f"unconditional[{name}] needs a non-empty rationale")
    if set(p["unconditional"]) != set(sreq):
        raise Void(
            "unconditional and startup.required must describe the same set — "
            "every unconditional rule loads at startup and vice versa.\n"
            f"        only in unconditional : {sorted(set(p['unconditional']) - set(sreq))}\n"
            f"        only in startup.required: {sorted(set(sreq) - set(p['unconditional']))}")

    if not isinstance(p["triggers"], dict):
        raise Void("triggers must be an object")
    for trig, spec in p["triggers"].items():
        if not isinstance(trig, str) or not trig.strip():
            raise Void(f"trigger key {trig!r} must be a non-empty string")
        _inside(trig, worktree, f"trigger path {trig!r}")
        if not isinstance(spec, dict):
            raise Void(f"triggers[{trig}] must be an object")
        treq = _strlist(spec.get("required"), f"triggers[{trig}].required")
        tforb = _strlist(spec.get("forbidden"), f"triggers[{trig}].forbidden")
        _disjoint(treq, tforb, f"triggers[{trig}].required", f"triggers[{trig}].forbidden")
        _disjoint(treq, gforb, f"triggers[{trig}].required", "global_forbidden")

    if p["mode"] == "evaluation-run" and p["triggers"]:
        for trig in p["triggers"]:
            if not (worktree / trig).exists():
                raise Void(f"evaluation-run profile registers trigger {trig!r} "
                           f"which does not exist in the worktree")
    return p


# ---- recording ---------------------------------------------------------------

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


# ---- classification ----------------------------------------------------------

def _looks_like_rule(path: pathlib.PurePath) -> bool:
    return path.suffix == ".md" and "rules" in path.parts and \
        any(part == ".claude" for part in path.parts)


def classify(events: list[dict], worktree: pathlib.Path, rules_dir: str):
    """-> (startup:set, lazy:{trigger:set}, non_rule:int). Raises Void on a
    malformed event or on out-of-worktree rule contamination."""
    rules_root = (worktree / rules_dir).resolve()
    startup: set[str] = set()
    lazy: dict[str, set[str]] = {}
    non_rule = 0

    for e in events:
        if not isinstance(e, dict) or e.get("_unparsed"):
            raise Void("log contains an unparseable hook payload")
        fp = e.get("file_path")
        if not isinstance(fp, str) or not fp:
            raise Void(f"event missing file_path: {json.dumps(e, default=str)[:120]}")
        try:
            rp = pathlib.Path(fp).resolve()
        except (OSError, ValueError) as ex:
            raise Void(f"unresolvable file_path {fp!r}: {ex}")

        if not rp.is_relative_to(rules_root):
            if _looks_like_rule(rp):
                raise Void(
                    f"CONTAMINATION: rule loaded from outside the graded worktree\n"
                    f"        {rp}\n"
                    f"        expected under {rules_root}\n"
                    f"        The run uses an isolated HOME/CLAUDE_CONFIG_DIR and "
                    f"--setting-sources project, so an external rule means the "
                    f"isolation leaked. Every count in this run is suspect.")
            non_rule += 1                    # CLAUDE.md, AutoMem, includes
            continue
        if rp.suffix != ".md":
            non_rule += 1
            continue

        if e.get("load_reason") == "path_glob_match":
            tfp = e.get("trigger_file_path")
            if not isinstance(tfp, str) or not tfp:
                raise Void(f"path_glob_match event without trigger_file_path: {rp.name}")
            lazy.setdefault(str(pathlib.Path(tfp).resolve()), set()).add(rp.name)
        else:
            startup.add(rp.name)
    return startup, lazy, non_rule


# ---- scoring -----------------------------------------------------------------

def score(startup: set[str], lazy: dict[str, set[str]], profile: dict,
          worktree: pathlib.Path) -> tuple[list[str], list[str]]:
    """-> (fails, notes). Mode decides how unexercised triggers are treated."""
    fails: list[str] = []
    notes: list[str] = []
    mode = profile["mode"]
    gforb = set(profile["global_forbidden"])

    exp = set(profile["startup"]["required"])
    if startup != exp:                                            # EXACT, both modes
        fails.append(f"startup set mismatch"
                     f"\n        missing:    {sorted(exp - startup)}"
                     f"\n        unexpected: {sorted(startup - exp)}")
    forb = set(profile["startup"]["forbidden"]) & startup
    if forb:
        fails.append(f"forbidden at startup but present: {sorted(forb)}")

    # global_forbidden applies to EVERY event, in both phases
    if gforb & startup:
        fails.append(f"globally forbidden rule loaded at startup: "
                     f"{sorted(gforb & startup)}")
    for key, got in sorted(lazy.items()):
        if gforb & got:
            fails.append(f"globally forbidden rule loaded on trigger "
                         f"{pathlib.Path(key).name}: {sorted(gforb & got)}")

    registered = {str((worktree / t).resolve()): t for t in profile["triggers"]}

    for key, trig in sorted(registered.items(), key=lambda kv: kv[1]):
        spec = profile["triggers"][trig]
        got = lazy.get(key)
        if got is None:
            if mode == "integration-probe":
                fails.append(
                    f"trigger {trig}: registered probe was never exercised — an "
                    f"integration probe must read every registered trigger "
                    f"(seen: {sorted(pathlib.Path(k).name for k in lazy) or 'none'})")
            else:
                notes.append(f"trigger {trig}: not exercised by this task "
                             f"(not a failure in evaluation-run mode)")
            continue
        want = set(spec["required"])
        if got != want:                                           # EXACT when observed
            fails.append(f"trigger {trig}: set mismatch"
                         f"\n        missing:    {sorted(want - got)}"
                         f"\n        unexpected: {sorted(got - want)}")
        bad = set(spec["forbidden"]) & got
        if bad:
            fails.append(f"trigger {trig}: forbidden rules loaded: {sorted(bad)}")

    unregistered = sorted(set(lazy) - set(registered))
    if unregistered:
        policy = profile["unregistered_trigger_policy"]
        for key in unregistered:
            try:
                shown = str(pathlib.Path(key).relative_to(worktree))
            except ValueError:
                shown = key
            line = f"unregistered lazy trigger {shown}: {sorted(lazy[key])}"
            (fails if policy == "fail" else notes).append(
                line + (f"  [policy={policy}]" if policy != "fail" else
                        "  [policy=fail: the profile does not permit it]"))
    return fails, notes


# ---- worktree-cleanliness assertion -----------------------------------------

def assert_clean_worktree(worktree: pathlib.Path, log: pathlib.Path) -> int:
    """Prove the observer wrote nothing inside the graded checkout."""
    problems = []
    if log.resolve().is_relative_to(worktree.resolve()):
        problems.append(f"log path {log} is inside the worktree")

    stale = worktree / ".claude" / "state" / "instructions-loaded.jsonl"
    if stale.exists():
        problems.append(f"legacy in-worktree log still present: {stale}")

    r = subprocess.run(["git", "-C", str(worktree), "status", "--porcelain"],
                       capture_output=True, text=True)
    dirty = [ln for ln in r.stdout.splitlines()
             if "instructions-loaded" in ln or "/state/" in ln]
    if dirty:
        problems.append("git status shows instrumentation output:\n        " +
                        "\n        ".join(dirty))

    print("assert-clean-worktree")
    print(f"  worktree : {worktree}")
    print(f"  log      : {log}  (outside: "
          f"{not log.resolve().is_relative_to(worktree.resolve())})")
    print(f"  git dirty entries mentioning instrumentation: {len(dirty)}")
    for p in problems:
        print(f"  FAIL  {p}")
    print("assert-clean-worktree: worktree unaffected by instrumentation"
          if not problems else
          f"assert-clean-worktree: {len(problems)} problem(s)")
    return OK if not problems else FAIL


# ---- verify ------------------------------------------------------------------

def verify(log: pathlib.Path, profile: dict, worktree: pathlib.Path,
           settle: float, timeout: float) -> int:
    if not log.exists():
        print(f"VOID: no event log at {log}. Was the InstructionsLoaded hook "
              f"registered and a fresh session run?", file=sys.stderr)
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
        startup, lazy, non_rule = classify(events, worktree, profile["rules_dir"])
    except Void as e:
        print(f"VOID: {e}", file=sys.stderr)
        return VOID

    if not startup and not lazy:
        print(f"VOID: no in-worktree rule events after filtering "
              f"({non_rule} non-rule). Expected at least the startup set.",
              file=sys.stderr)
        return VOID

    fails, notes = score(startup, lazy, profile, worktree)

    print("check-instructions-loaded")
    print(f"  profile            : {profile['profile_id']}  [{profile['mode']}]")
    print(f"  worktree           : {worktree}")
    print(f"  log                : {log}")
    print(f"  events / non-rule  : {len(events)} / {non_rule}")
    print(f"  startup            : {sorted(startup)}")
    for k, v in sorted(lazy.items()):
        print(f"  lazy [{pathlib.Path(k).name}] : {sorted(v)}")
    for n in notes:
        print(f"  NOTE  {n}")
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
    ap.add_argument("--assert-clean-worktree", action="store_true")
    ap.add_argument("--profile", default=str(DEFAULT_PROFILE))
    ap.add_argument("--run-id", default=os.environ.get("CLAUDE_EVAL_RUN_ID", "default"))
    ap.add_argument("--log", default=None,
                    help="explicit log path; defaults OUTSIDE the worktree "
                         "(see the module docstring)")
    ap.add_argument("--worktree", default=str(REPO))
    ap.add_argument("--settle", type=float, default=2.0)
    ap.add_argument("--timeout", type=float, default=30.0)
    a = ap.parse_args()

    worktree = pathlib.Path(a.worktree).resolve()
    log = pathlib.Path(a.log) if a.log else default_log(a.run_id)

    if a.record:
        return record(log)
    if a.reset:
        log.unlink(missing_ok=True)
        print(f"cleared {log}")
        return OK
    if a.assert_clean_worktree:
        return assert_clean_worktree(worktree, log)
    if a.verify:
        try:
            assert_log_outside(log, worktree)
            profile = load_profile(pathlib.Path(a.profile), worktree)
        except Void as e:
            print(f"VOID: {e}", file=sys.stderr)
            return VOID
        return verify(log, profile, worktree, a.settle, a.timeout)
    ap.print_help()
    return OK


if __name__ == "__main__":
    sys.exit(main())
