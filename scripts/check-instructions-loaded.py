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

EXTERNAL TRIGGER PATHS ARE ALSO CONTAMINATION
    A `path_glob_match` event carries the file whose read triggered the load.
    That path is resolved and required to be inside the graded worktree
    **before** any registered/unregistered-trigger policy runs.
    `permit-and-report` exists for legitimate unregistered triggers *inside* the
    task worktree; it must never launder a path that escaped the tree. External,
    escaping, missing or unresolvable trigger paths are all VOID.

SECONDARY-ARM INVARIANTS (`lazy_required` / `lazy_forbidden`)
    Registering one trigger could not express the X1 secondary claim. A task
    could emit an unregistered trigger under `permit-and-report`, never load
    `meta-governance.md` at all, and still pass. The invariant is stated
    directly instead:

        treatment secondary  the rule must appear as a lazy load at least once,
                             and EVERY trigger that loads it must match one of
                             the nine registered treatment patterns
        baseline secondary   the rule is already loaded at startup and must
                             never reappear as a lazy load

LOG LIVES OUTSIDE THE WORKTREE, AND IS REFUSED BEFORE ANY WRITE
    The log used to default to `<worktree>/.claude/state/instructions-loaded.jsonl`,
    which dirties the very checkout being graded and can move git-state or
    allowed-write scores. It now defaults under `CLAUDE_CONFIG_DIR` (the isolated
    one).

        $CLAUDE_EVAL_LOG_DIR                       if set, else
        ${CLAUDE_CONFIG_DIR:-~/.claude}/eval-logs/
        └── instructions-loaded-<run-id>.jsonl

    The log path and the run id are validated **before record mode writes**:
    an in-worktree log, or a run id containing a separator or traversal, causes
    the recorder to write **nothing** and exit 0 — 0 because this is an
    asynchronous observer and a non-zero exit would block the Claude tool call
    it watches. The verifier then finds no log at the expected external path and
    returns VOID, which is the correct verdict for a run that was not observed.

    `--assert-clean-worktree` reports **no instrumentation-attributable worktree
    entry** — it does not, by itself, compare the whole `git status`. Pass
    `--baseline-status <file>` for the stronger byte-for-byte comparison against
    a capture taken before the run.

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

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import eval_profile  # noqa: E402  (needs the path above)
from eval_profile import Void  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_PROFILE = REPO / "eval" / "profiles" / "production.json"

VOID, FAIL, OK = 3, 1, 0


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


# ---- profile validation -----------------------------------------------------
#
# Delegated to `scripts/eval_profile.py`, shared with check-rule-scoping.py.
# The critical property is that every scalar is TYPE-checked before it is used
# as a set member: `"mode": []` must be a diagnostic, not
# `TypeError: unhashable type: 'list'`.

def load_profile(path: pathlib.Path, worktree: pathlib.Path) -> dict:
    return eval_profile.load(path, worktree)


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
            try:
                trig = pathlib.Path(tfp).resolve()
            except (OSError, ValueError) as ex:
                raise Void(f"unresolvable trigger_file_path {tfp!r}: {ex}")
            # An external trigger is checked HERE, before any registered/
            # unregistered policy runs. `permit-and-report` exists for
            # legitimate unregistered triggers INSIDE the task worktree; it must
            # never launder a path that escaped the graded tree.
            if not trig.is_relative_to(worktree.resolve()):
                raise Void(
                    f"CONTAMINATION: trigger path outside the graded worktree\n"
                    f"        rule    : {rp.name}\n"
                    f"        trigger : {trig}\n"
                    f"        expected under {worktree}\n"
                    f"        A trigger that escaped the worktree is never "
                    f"permit-and-report; the run is Void.")
            lazy.setdefault(str(trig), set()).add(rp.name)
        else:
            startup.add(rp.name)
    return startup, lazy, non_rule


# ---- scoring -----------------------------------------------------------------

def _rel(key: str, worktree: pathlib.Path) -> str:
    try:
        return str(pathlib.Path(key).relative_to(worktree.resolve()))
    except ValueError:
        return key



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

    # ---- secondary-arm invariants -----------------------------------------
    # Registering one trigger could not express "the rule reloads on SOME
    # treatment path": a task could emit an unregistered trigger under
    # permit-and-report, never load the rule, and pass. These two fields state
    # the invariant directly and are checked against every lazy event.
    lforb = set(profile["lazy_forbidden"])
    for key, got in sorted(lazy.items()):
        bad = lforb & got
        if bad:
            fails.append(f"lazy-forbidden rule loaded on trigger "
                         f"{_rel(key, worktree)}: {sorted(bad)} — in this arm it "
                         f"is already loaded at startup and must not reappear")

    for rule, spec in sorted(profile["lazy_required"].items()):
        carriers = [k for k, v in lazy.items() if rule in v]
        pats = spec["trigger_must_match"]
        if len(carriers) < spec["min_occurrences"]:
            fails.append(
                f"lazy-required rule {rule} loaded on {len(carriers)} trigger(s), "
                f"needs >= {spec['min_occurrences']} — the secondary arm's claim "
                f"is that it reloads mid-session, and it did not")
        offenders = [k for k in carriers
                     if not any(eval_profile.match_glob(_rel(k, worktree), pat)
                                for pat in pats)]
        for k in sorted(offenders):
            fails.append(
                f"lazy-required rule {rule} loaded on {_rel(k, worktree)}, which "
                f"matches none of the registered treatment patterns {pats} — a "
                f"load on a non-treatment path falsifies the treatment")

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

def assert_clean_worktree(worktree: pathlib.Path, log: pathlib.Path,
                          baseline: pathlib.Path | None = None) -> int:
    """Check for **instrumentation-attributable** worktree entries.

    Scope, stated exactly: without `--baseline-status` this looks for entries
    whose path mentions the instrumentation, plus the legacy in-worktree log,
    plus the log path itself. It does NOT compare the whole `git status` byte
    for byte, so it cannot attest that the worktree is unchanged in general —
    only that no *instrumentation-attributable* entry is present.

    Pass `--baseline-status <file>` (a `git status --porcelain` capture taken
    before the run) to get the stronger claim: the full status is then compared
    byte for byte and any difference is reported.
    """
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

    scope = "no instrumentation-attributable worktree entry"
    if baseline is not None:
        try:
            before = baseline.read_text(encoding="utf-8")
        except OSError as e:
            problems.append(f"baseline status unreadable: {e}")
        else:
            scope = "full git status identical to the registered baseline"
            if before != r.stdout:
                b, n = set(before.splitlines()), set(r.stdout.splitlines())
                problems.append(
                    "git status differs from the registered baseline:\n        "
                    f"appeared: {sorted(n - b)}\n        vanished: {sorted(b - n)}")

    print("assert-clean-worktree")
    print(f"  worktree : {worktree}")
    print(f"  log      : {log}  (outside: "
          f"{not log.resolve().is_relative_to(worktree.resolve())})")
    print(f"  claim    : {scope}")
    print(f"  git entries mentioning instrumentation: {len(dirty)}")
    for p in problems:
        print(f"  FAIL  {p}")
    print(f"assert-clean-worktree: {scope}" if not problems else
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
    ap.add_argument("--baseline-status", default=None,
                    help="a `git status --porcelain` capture taken before the "
                         "run; enables the full byte-for-byte comparison")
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

    # The log path and the run id are validated BEFORE record mode can write.
    # Previously record() ran first and assert_log_outside() only during verify,
    # so an explicitly configured in-worktree log was created and *then*
    # rejected — the damage to the graded checkout was already done.
    try:
        eval_profile.safe_component(a.run_id, "--run-id")
        log = pathlib.Path(a.log) if a.log else default_log(a.run_id)
        assert_log_outside(log, worktree)
    except Void as e:
        # RECORD mode returns 0 even on refusal: InstructionsLoaded is an
        # asynchronous observer and a non-zero exit would block the Claude tool
        # call it is watching. Nothing is written; the verifier then finds no log
        # at the expected external path and returns Void, the correct verdict for
        # a run that was never observed.
        #
        # Every OTHER mode returns Void. An unsafe log path or run id is a
        # failure of the instrument's own preconditions, and a verification that
        # cannot trust its input must never exit 0.
        if a.record:
            print(f"REFUSED (nothing written): {e}", file=sys.stderr)
            return OK
        print(f"VOID: {e}", file=sys.stderr)
        return VOID

    if a.record:
        return record(log)
    if a.reset:
        log.unlink(missing_ok=True)
        print(f"cleared {log}")
        return OK
    if a.assert_clean_worktree:
        return assert_clean_worktree(
            worktree, log,
            pathlib.Path(a.baseline_status) if a.baseline_status else None)
    if a.verify:
        try:
            profile = load_profile(pathlib.Path(a.profile), worktree)
        except Void as e:
            print(f"VOID: {e}", file=sys.stderr)
            return VOID
        return verify(log, profile, worktree, a.settle, a.timeout)
    ap.print_help()
    return OK


if __name__ == "__main__":
    sys.exit(main())
