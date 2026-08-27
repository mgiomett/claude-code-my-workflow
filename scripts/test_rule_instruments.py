#!/usr/bin/env python3
"""
test_rule_instruments.py — deterministic synthetic regression tests for the
profile-driven rule-loading instruments.

The point is that the SAME verifier code must score both X1 arms correctly, with
only the registered profile differing. Both instruments once hardcoded production
state and would have rejected the X1 treatment by construction.

Nothing here touches a real session, a real `~/.claude`, or the live repo: every
case builds a synthetic worktree, profile, and event log in a temp dir.

    python3 scripts/test_rule_instruments.py

Exit 0 = the positive baselines passed and every negative case produced the
expected non-zero outcome. Exit 1 = at least one case misbehaved.

SCOPE — read this before citing the result
    These tests exercise the verifiers against synthetic input. They do NOT
    establish that any profile describes the live repository, and they are NOT a
    substitute for a live `InstructionsLoaded` session, which has not been run.
    The live integration probe is a separate, later phase.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
INSTR = REPO / "scripts" / "check-instructions-loaded.py"
SCOPE = REPO / "scripts" / "check-rule-scoping.py"
PROFILES = REPO / "eval" / "profiles"
VOID, FAIL, OK = 3, 1, 0

RAT = "synthetic rationale for the test fixture"
UNCOND_5 = ["meta-governance.md", "orchestrator-protocol.md",
            "plan-first-workflow.md", "prompt-shaping.md", "session-logging.md"]
UNCOND_4 = UNCOND_5[1:]
MG = "meta-governance.md"
NEVER = "cross-artifact-review.md"
TRIG_R = "scripts/R/03_analyze.R"
TRIG_RULE = ".claude/rules/quality-gates.md"
LAZY_R = ["content-invariants.md", "inference-robustness.md",
          "knowledge-base-template.md", "orchestrator-research.md",
          "quality-gates.md", "r-code-conventions.md",
          "replication-protocol.md", "tikz-measurement.md"]


# ---------- fixture builders --------------------------------------------------

X1_PATHS = ["CLAUDE.md", "MEMORY.md", "README.md", "CHANGELOG.md", ".gitignore",
            ".claude/**", "quality_reports/**", "templates/**", "guide/**"]


def profile(tmp: pathlib.Path, uncond: list[str], triggers: dict[str, list[str]],
            mode: str = "integration-probe",
            global_forbidden: list[str] = (NEVER,),
            policy: str = "fail",
            startup_forbidden: list[str] = (NEVER,),
            arm: str = "baseline", stratum: str = "probe",
            lazy_forbidden: list[str] = (),
            lazy_required: dict | None = None,
            expected_paths: dict | None = None,
            override: dict | None = None) -> pathlib.Path:
    d = {"schema_version": "3.0.0", "profile_id": "synthetic", "mode": mode,
         "arm": arm, "stratum": stratum,
         "description": "test fixture", "rules_dir": ".claude/rules",
         "startup": {"required": sorted(uncond),
                     "forbidden": sorted(startup_forbidden)},
         "unconditional": {k: RAT for k in sorted(uncond)},
         "global_forbidden": sorted(global_forbidden),
         "lazy_forbidden": sorted(lazy_forbidden),
         "lazy_required": lazy_required or {},
         "expected_paths": expected_paths or {},
         "unregistered_trigger_policy": policy,
         "triggers": {t: {"required": sorted(v),
                          "forbidden": sorted(set(startup_forbidden) - set(v))}
                      for t, v in triggers.items()}}
    if override:
        d.update(override)
    p = tmp / "profile.json"
    p.write_text(json.dumps(d, indent=1))
    return p


def worktree(tmp: pathlib.Path, rule_names: list[str]) -> pathlib.Path:
    wt = tmp / "wt"
    (wt / ".claude" / "rules").mkdir(parents=True, exist_ok=True)
    (wt / "scripts" / "R").mkdir(parents=True, exist_ok=True)
    (wt / "scripts" / "R" / "03_analyze.R").write_text("# fixture\n")
    for n in set(rule_names) | {"quality-gates.md"}:
        (wt / ".claude" / "rules" / n).write_text("# fixture\n")
    # a treatment-path file and a non-treatment-path file, for the secondary tests
    (wt / "CLAUDE.md").write_text("# fixture\n")
    (wt / "guide").mkdir(exist_ok=True)
    (wt / "guide" / "workflow-guide.qmd").write_text("# fixture\n")
    (wt / "Slides").mkdir(exist_ok=True)
    (wt / "Slides" / "Lecture01.tex").write_text("% fixture\n")
    return wt


def log(tmp: pathlib.Path, wt: pathlib.Path, startup: list[str],
        lazy: dict[str, list[str]], extra: list[dict] | None = None) -> pathlib.Path:
    lines = []
    for n in startup:
        lines.append({"hook_event_name": "InstructionsLoaded",
                      "file_path": str(wt / ".claude" / "rules" / n),
                      "memory_type": "Project", "load_reason": "include"})
    for trig, names in lazy.items():
        for n in names:
            lines.append({"hook_event_name": "InstructionsLoaded",
                          "file_path": str(wt / ".claude" / "rules" / n),
                          "memory_type": "Project",
                          "load_reason": "path_glob_match",
                          "trigger_file_path": str(wt / trig)})
    lines += extra or []
    p = tmp / "events.jsonl"
    p.write_text("".join(json.dumps(x) + "\n" for x in lines))
    return p


def run_instr(prof, lg, wt, timeout="4", settle="0.1") -> int:
    return subprocess.run(
        [sys.executable, str(INSTR), "--verify", "--profile", str(prof),
         "--log", str(lg), "--worktree", str(wt),
         "--settle", settle, "--timeout", timeout],
        capture_output=True, text=True).returncode


CASES: list[tuple[str, object]] = []


def case(name, fn):
    CASES.append((name, fn))


def _arm(uncond, triggers, log_startup, log_lazy, extra=None, timeout="4",
         mode="integration-probe", global_forbidden=(NEVER,), policy="fail",
         startup_forbidden=(NEVER,), override=None, arm="baseline",
         stratum="probe", lazy_forbidden=(), lazy_required=None,
         expected_paths=None):
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        names = set(uncond) | set(log_startup) | {NEVER}
        for v in list(triggers.values()) + list(log_lazy.values()):
            names |= set(v)
        wt = worktree(tmp, sorted(names))
        pr = profile(tmp, uncond, triggers, mode, list(global_forbidden), policy,
                     list(startup_forbidden), arm, stratum, list(lazy_forbidden),
                     lazy_required, expected_paths, override)
        lg = log(tmp, wt, log_startup, log_lazy, extra)
        return run_instr(pr, lg, wt, timeout=timeout)


# ---------- 1. positive baselines: same code, both arms -----------------------

case("IL production profile: exact startup + exact lazy set succeeds",
     lambda: _arm(UNCOND_5, {TRIG_R: LAZY_R}, UNCOND_5, {TRIG_R: LAZY_R}) == OK)

case("IL X1 BASELINE (meta-governance unconditional) succeeds",
     lambda: _arm(UNCOND_5, {TRIG_R: LAZY_R}, UNCOND_5, {TRIG_R: LAZY_R}) == OK)

case("IL X1 TREATMENT (meta-governance absent at startup) succeeds "
     "— same verifier, different profile",
     lambda: _arm(UNCOND_4, {TRIG_R: LAZY_R}, UNCOND_4, {TRIG_R: LAZY_R},
                  startup_forbidden=(NEVER, MG)) == OK)


# ---------- 2. mode separation: probe vs evaluation-run -----------------------

case("IL integration-probe FAILS when a registered probe was never exercised",
     lambda: _arm(UNCOND_5, {TRIG_R: LAZY_R}, UNCOND_5, {},
                  mode="integration-probe") == FAIL)

case("IL evaluation-run SUCCEEDS without the unrelated probe "
     "— a graded task must not be required to read a file nobody asked for",
     lambda: _arm(UNCOND_5, {TRIG_R: LAZY_R}, UNCOND_5, {},
                  mode="evaluation-run", policy="permit-and-report") == OK)

case("IL evaluation-run still compares a registered trigger EXACTLY once "
     "the task does exercise it",
     lambda: _arm(UNCOND_5, {TRIG_R: LAZY_R}, UNCOND_5,
                  {TRIG_R: LAZY_R[:-1]}, mode="evaluation-run",
                  policy="permit-and-report") == FAIL)

case("IL evaluation-run still compares the startup set EXACTLY",
     lambda: _arm(UNCOND_5, {}, UNCOND_5[:-1], {}, mode="evaluation-run",
                  policy="permit-and-report") == FAIL)


# ---------- 3. global_forbidden applies to every event ------------------------

case("IL evaluation-run: globally forbidden rule at STARTUP fails "
     "(X1 treatment primary task)",
     lambda: _arm(UNCOND_4, {}, UNCOND_4 + [MG], {}, mode="evaluation-run",
                  global_forbidden=(NEVER, MG), policy="permit-and-report",
                  startup_forbidden=(NEVER, MG)) == FAIL)

case("IL evaluation-run: globally forbidden rule on a LAZY trigger fails "
     "— startup-only forbidding would have missed this",
     lambda: _arm(UNCOND_4, {}, UNCOND_4, {TRIG_R: [MG]},
                  mode="evaluation-run", global_forbidden=(NEVER, MG),
                  policy="permit-and-report", startup_forbidden=(NEVER, MG)) == FAIL)

case("IL X1 treatment SECONDARY: meta-governance on its own trigger is allowed",
     lambda: _arm(UNCOND_4, {TRIG_RULE: ["summary-parity.md", MG]}, UNCOND_4,
                  {TRIG_RULE: ["summary-parity.md", MG]}, mode="evaluation-run",
                  global_forbidden=(NEVER,), policy="permit-and-report",
                  startup_forbidden=(NEVER, MG)) == OK)


# ---------- 4. unregistered lazy triggers follow the declared policy ----------

case("IL unregistered lazy trigger under policy=fail FAILS",
     lambda: _arm(UNCOND_5, {}, UNCOND_5, {TRIG_R: ["quality-gates.md"]},
                  mode="evaluation-run", policy="fail") == FAIL)

case("IL unregistered lazy trigger under policy=permit-and-report PASSES "
     "(and is reported, never silently dropped)",
     lambda: _arm(UNCOND_5, {}, UNCOND_5, {TRIG_R: ["quality-gates.md"]},
                  mode="evaluation-run", policy="permit-and-report") == OK)


def _unregistered_is_reported() -> bool:
    """permit-and-report must still PRINT the trigger: permitting is not ignoring."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, UNCOND_5 + [NEVER, "quality-gates.md"])
        pr = profile(tmp, UNCOND_5, {}, "evaluation-run", [NEVER],
                     "permit-and-report")
        lg = log(tmp, wt, UNCOND_5, {TRIG_R: ["quality-gates.md"]})
        r = subprocess.run(
            [sys.executable, str(INSTR), "--verify", "--profile", str(pr),
             "--log", str(lg), "--worktree", str(wt), "--settle", "0.1",
             "--timeout", "4"], capture_output=True, text=True)
        return r.returncode == OK and "unregistered lazy trigger" in r.stdout


case("IL permit-and-report PRINTS the unregistered trigger", _unregistered_is_reported)


# ---------- 5. contamination vs non-rule events ------------------------------

def _out_of_worktree_rule():
    """Under isolated HOME + --setting-sources project this is contamination."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, UNCOND_5 + LAZY_R + [NEVER])
        other = tmp / "elsewhere" / ".claude" / "rules"
        other.mkdir(parents=True)
        (other / "user-scope.md").write_text("#\n")
        pr = profile(tmp, UNCOND_5, {TRIG_R: LAZY_R})
        lg = log(tmp, wt, UNCOND_5, {TRIG_R: LAZY_R},
                 extra=[{"hook_event_name": "InstructionsLoaded",
                         "file_path": str(other / "user-scope.md"),
                         "load_reason": "include"}])
        return run_instr(pr, lg, wt)


case("IL out-of-worktree RULE event is VOID (isolation leak), never a pass",
     lambda: _out_of_worktree_rule() == VOID)


def _non_rule_events(kind_paths: list[str]):
    """CLAUDE.md / AutoMem / includes are ignored and counted, not scored."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, UNCOND_5 + LAZY_R + [NEVER])
        extra = []
        for rel in kind_paths:
            p = wt / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("#\n")
            extra.append({"hook_event_name": "InstructionsLoaded",
                          "file_path": str(p), "load_reason": "include"})
        pr = profile(tmp, UNCOND_5, {TRIG_R: LAZY_R})
        lg = log(tmp, wt, UNCOND_5, {TRIG_R: LAZY_R}, extra=extra)
        r = subprocess.run(
            [sys.executable, str(INSTR), "--verify", "--profile", str(pr),
             "--log", str(lg), "--worktree", str(wt), "--settle", "0.1",
             "--timeout", "4"], capture_output=True, text=True)
        return r.returncode, r.stdout


def _non_rule_counted(paths: list[str], expected: int) -> bool:
    rc, out = _non_rule_events(paths)
    line = next((l for l in out.splitlines() if "non-rule" in l), "")
    return rc == OK and line.strip().endswith(f"/ {expected}")


case("IL in-worktree NON-RULE event (CLAUDE.md) is ignored and counted once",
     lambda: _non_rule_counted(["CLAUDE.md"], 1))

case("IL in-worktree non-rule events (CLAUDE.md + AutoMem) both counted, still passes",
     lambda: _non_rule_counted(["CLAUDE.md", ".claude/memory/MEMORY.md"], 2))


def _unresolvable():
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, UNCOND_5 + LAZY_R + [NEVER])
        pr = profile(tmp, UNCOND_5, {TRIG_R: LAZY_R})
        lg = log(tmp, wt, UNCOND_5, {TRIG_R: LAZY_R},
                 extra=[{"hook_event_name": "InstructionsLoaded",
                         "file_path": "\x00/bad", "load_reason": "include"}])
        return run_instr(pr, lg, wt)


case("IL unresolvable file_path returns VOID", lambda: _unresolvable() == VOID)


# ---------- 6. log location and worktree cleanliness -------------------------

def _log_default_outside() -> bool:
    """The default log path must not land inside the graded worktree."""
    import os
    env = dict(os.environ)
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, UNCOND_5)
        env["CLAUDE_CONFIG_DIR"] = str(tmp / "cfg")
        env.pop("CLAUDE_EVAL_LOG_DIR", None)
        r = subprocess.run(
            [sys.executable, str(INSTR), "--verify", "--profile",
             str(profile(tmp, UNCOND_5, {})), "--worktree", str(wt),
             "--run-id", "t1", "--settle", "0.1", "--timeout", "2"],
            capture_output=True, text=True, env=env)
        # no log yet => VOID, and the path it names must be outside the worktree
        return r.returncode == VOID and str(wt) not in r.stderr


case("IL default log path lives OUTSIDE the graded worktree", _log_default_outside)


def _explicit_inside_log_is_void() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, UNCOND_5)
        inside = wt / ".claude" / "state" / "instructions-loaded.jsonl"
        inside.parent.mkdir(parents=True, exist_ok=True)
        inside.write_text("")
        return run_instr(profile(tmp, UNCOND_5, {}), inside, wt) == VOID


case("IL a log path INSIDE the worktree is refused as VOID",
     _explicit_inside_log_is_void)


def _recorder_leaves_worktree_clean() -> bool:
    """Record events, then prove git status inside the worktree is unchanged."""
    import os
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, UNCOND_5)
        subprocess.run(["git", "-C", str(wt), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(wt), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(wt), "-c", "user.email=t@t",
                        "-c", "user.name=t", "commit", "-qm", "base"], check=True)
        before = subprocess.run(["git", "-C", str(wt), "status", "--porcelain"],
                                capture_output=True, text=True).stdout

        env = dict(os.environ)
        env["CLAUDE_CONFIG_DIR"] = str(tmp / "cfg")
        env.pop("CLAUDE_EVAL_LOG_DIR", None)
        for n in UNCOND_5:
            subprocess.run(
                [sys.executable, str(INSTR), "--record", "--run-id", "t2"],
                input=json.dumps({"hook_event_name": "InstructionsLoaded",
                                  "file_path": str(wt / ".claude/rules" / n),
                                  "load_reason": "include"}),
                capture_output=True, text=True, env=env)

        after = subprocess.run(["git", "-C", str(wt), "status", "--porcelain"],
                               capture_output=True, text=True).stdout
        wrote = list((tmp / "cfg" / "eval-logs").glob("*.jsonl"))
        clean = subprocess.run(
            [sys.executable, str(INSTR), "--assert-clean-worktree",
             "--worktree", str(wt), "--run-id", "t2"],
            capture_output=True, text=True, env=env)
        return (before == after and len(wrote) == 1
                and sum(1 for _ in wrote[0].read_text().splitlines()) == 5
                and clean.returncode == OK)


case("IL recorder writes outside the worktree and leaves git status unchanged",
     _recorder_leaves_worktree_clean)


# ---------- 7. profile validation is strict and never crashes ----------------

def _bad_profile(override: dict) -> int:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, UNCOND_5)
        pr = profile(tmp, UNCOND_5, {}, override=override)
        lg = log(tmp, wt, UNCOND_5, {})
        return run_instr(pr, lg, wt)


case("PV unsupported schema_version -> VOID",
     lambda: _bad_profile({"schema_version": "1.0.0"}) == VOID)

case("PV missing mode -> VOID",
     lambda: _bad_profile({"mode": None}) == VOID or
             _bad_profile({"mode": "whatever"}) == VOID)

case("PV unknown unregistered_trigger_policy -> VOID",
     lambda: _bad_profile({"unregistered_trigger_policy": "shrug"}) == VOID)

case("PV startup.required as a string instead of a list -> VOID",
     lambda: _bad_profile({"startup": {"required": "meta-governance.md",
                                       "forbidden": []}}) == VOID)

case("PV duplicate entry in startup.required -> VOID",
     lambda: _bad_profile({"startup": {"required": UNCOND_5 + [MG],
                                       "forbidden": []}}) == VOID)

case("PV required and forbidden overlapping -> VOID",
     lambda: _bad_profile({"startup": {"required": UNCOND_5,
                                       "forbidden": [MG]}}) == VOID)

case("PV global_forbidden overlapping startup.required -> VOID",
     lambda: _bad_profile({"global_forbidden": [MG]}) == VOID)

case("PV unconditional set != startup.required set -> VOID",
     lambda: _bad_profile({"unconditional": {k: RAT for k in UNCOND_4}}) == VOID)

case("PV unconditional with an empty rationale -> VOID",
     lambda: _bad_profile({"unconditional": {**{k: RAT for k in UNCOND_5},
                                             MG: "   "}}) == VOID)

case("PV absolute rules_dir -> VOID",
     lambda: _bad_profile({"rules_dir": "/etc/claude/rules"}) == VOID)

case("PV rules_dir escaping the worktree -> VOID",
     lambda: _bad_profile({"rules_dir": "../outside/.claude/rules"}) == VOID)

case("PV absolute trigger path -> VOID",
     lambda: _bad_profile({"triggers": {"/etc/passwd": {"required": [],
                                                        "forbidden": []}}}) == VOID)

case("PV trigger path escaping the worktree -> VOID",
     lambda: _bad_profile({"triggers": {"../evil.R": {"required": [],
                                                      "forbidden": []}}}) == VOID)

case("PV non-string rule name in a list -> VOID",
     lambda: _bad_profile({"startup": {"required": UNCOND_5 + [7],
                                       "forbidden": []}}) == VOID)

case("PV triggers as a list instead of an object -> VOID",
     lambda: _bad_profile({"triggers": []}) == VOID)


def _unreadable_profile() -> int:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, UNCOND_5)
        pr = tmp / "broken.json"
        pr.write_text("{not json")
        return run_instr(pr, log(tmp, wt, UNCOND_5, {}), wt)


case("PV unparseable profile JSON -> VOID (diagnostic, not a traceback)",
     lambda: _unreadable_profile() == VOID)


# ---------- 8. VOID paths on the log ----------------------------------------

def _empty_log():
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); wt = worktree(tmp, UNCOND_5)
        pr = profile(tmp, UNCOND_5, {TRIG_R: LAZY_R})
        lg = tmp / "events.jsonl"; lg.write_text("")
        return run_instr(pr, lg, wt)


case("IL empty log returns VOID, not success", lambda: _empty_log() == VOID)


def _missing_log():
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); wt = worktree(tmp, UNCOND_5)
        pr = profile(tmp, UNCOND_5, {TRIG_R: LAZY_R})
        return run_instr(pr, tmp / "nope.jsonl", wt)


case("IL absent log returns VOID", lambda: _missing_log() == VOID)


def _unsettled():
    """A log that keeps growing during the settle window must time out to VOID."""
    import threading, time
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); wt = worktree(tmp, UNCOND_5)
        pr = profile(tmp, UNCOND_5, {TRIG_R: LAZY_R})
        lg = log(tmp, wt, UNCOND_5, {TRIG_R: LAZY_R})
        stop = threading.Event()

        def grow():
            while not stop.is_set():
                with lg.open("a") as fh:
                    fh.write(json.dumps({"hook_event_name": "InstructionsLoaded",
                                         "file_path": str(wt / ".claude/rules/x.md"),
                                         "load_reason": "include"}) + "\n")
                time.sleep(0.05)
        t = threading.Thread(target=grow, daemon=True); t.start()
        try:
            rc = run_instr(pr, lg, wt, timeout="1.5", settle="1.0")
        finally:
            stop.set(); t.join(timeout=1)
        return rc


case("IL unsettled log times out to VOID", lambda: _unsettled() == VOID)


def _malformed():
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); wt = worktree(tmp, UNCOND_5)
        pr = profile(tmp, UNCOND_5, {TRIG_R: LAZY_R})
        lg = log(tmp, wt, UNCOND_5, {TRIG_R: LAZY_R})
        with lg.open("a") as fh:
            fh.write("{not json\n")
        return run_instr(pr, lg, wt)


case("IL malformed JSON line returns VOID", lambda: _malformed() == VOID)


def _no_filepath():
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); wt = worktree(tmp, UNCOND_5)
        pr = profile(tmp, UNCOND_5, {TRIG_R: LAZY_R})
        lg = log(tmp, wt, UNCOND_5, {TRIG_R: LAZY_R},
                 extra=[{"hook_event_name": "InstructionsLoaded",
                         "load_reason": "include"}])
        return run_instr(pr, lg, wt)


case("IL event without file_path returns VOID", lambda: _no_filepath() == VOID)


# ---------- 9. FAIL paths on the events --------------------------------------

case("IL missing expected startup rule FAILS",
     lambda: _arm(UNCOND_5, {TRIG_R: LAZY_R}, UNCOND_5[:-1],
                  {TRIG_R: LAZY_R}) == FAIL)

case("IL unexpected extra startup rule FAILS",
     lambda: _arm(UNCOND_5, {TRIG_R: LAZY_R}, UNCOND_5 + ["quality-gates.md"],
                  {TRIG_R: LAZY_R}) == FAIL)

case("IL forbidden startup rule (cross-artifact-review) FAILS",
     lambda: _arm(UNCOND_5, {TRIG_R: LAZY_R}, UNCOND_5 + [NEVER],
                  {TRIG_R: LAZY_R}) == FAIL)

case("IL correct lazy rule under the WRONG trigger FAILS",
     lambda: _arm(UNCOND_5, {TRIG_R: LAZY_R}, UNCOND_5,
                  {TRIG_R: LAZY_R[:-1], TRIG_RULE: [LAZY_R[-1]]}) == FAIL)

case("IL extra lazy rule for the tested trigger FAILS (exact set, not subset)",
     lambda: _arm(UNCOND_5, {TRIG_R: LAZY_R}, UNCOND_5,
                  {TRIG_R: LAZY_R + ["summary-parity.md"]}) == FAIL)

case("IL treatment profile scored against BASELINE events FAILS "
     "— proves the profile, not the code, decides",
     lambda: _arm(UNCOND_4, {TRIG_R: LAZY_R}, UNCOND_5, {TRIG_R: LAZY_R},
                  startup_forbidden=(NEVER, MG)) == FAIL)


# ---------- 10. check-rule-scoping: profile-driven allowlist ------------------

def _scope(profile_name: str, rules: dict[str, list[str] | None]) -> int:
    """Block-list fixtures. For exact syntax control use _scope_raw."""
    with tempfile.TemporaryDirectory() as td:
        rd = pathlib.Path(td) / "rules"; rd.mkdir(parents=True)
        for name, paths in rules.items():
            body = "# fixture\n"
            if paths:
                body = ("---\npaths:\n"
                        + "".join(f'  - "{p}"\n' for p in paths)
                        + "---\n" + body)
            (rd / name).write_text(body)
        return subprocess.run(
            [sys.executable, str(SCOPE), "--profile", str(PROFILES / profile_name),
             "--rules-dir", str(rd)], capture_output=True, text=True).returncode


PROD_RULES = {n: None for n in UNCOND_5}
# The treated fixture must carry the FULL registered nine-path scope. It used to
# carry two patterns, which satisfied S2/S3/S4 and was accepted as "the
# treatment"; S6 now rejects that, and the case below would silently invert.
TREAT_RULES = {**{n: None for n in UNCOND_4}, MG: list(X1_PATHS)}

case("RS production profile accepts production rule set",
     lambda: _scope("production.json", PROD_RULES) == OK)

case("RS x1-baseline profile accepts the same set",
     lambda: _scope("x1-baseline.json", PROD_RULES) == OK)

case("RS x1-treatment profile accepts the TREATED set "
     "— same checker, different profile",
     lambda: _scope("x1-treatment.json", TREAT_RULES) == OK)

case("RS production profile REJECTS the treated set (stale allowlist)",
     lambda: _scope("production.json", TREAT_RULES) == FAIL)

case("RS x1-treatment profile REJECTS the untreated set "
     "(meta-governance unconditional but not allowed)",
     lambda: _scope("x1-treatment.json", PROD_RULES) == FAIL)


# ---------- 11. frontmatter syntax: inline vs block, byte-exact --------------

def _scope_raw(profile_name: str, files: dict[str, str]) -> int:
    """Write rule bodies VERBATIM, so each syntax fixture is exactly what it says."""
    with tempfile.TemporaryDirectory() as td:
        rd = pathlib.Path(td) / "rules"; rd.mkdir(parents=True)
        for name, body in files.items():
            (rd / name).write_text(body)
        return subprocess.run(
            [sys.executable, str(SCOPE), "--profile", str(PROFILES / profile_name),
             "--rules-dir", str(rd)], capture_output=True, text=True).returncode


PROD_BODIES = {n: "# fixture\n" for n in UNCOND_5}

case("RS S1 inert `globs:` FAILS (the Cursor key that scopes nothing)",
     lambda: _scope_raw("production.json",
        {**PROD_BODIES,
         "inert.md": '---\nglobs: ["**/*.tex"]\n---\n# fixture\n'}) == FAIL)

case("RS S1 inert `alwaysApply:` FAILS even beside a valid paths:",
     lambda: _scope_raw("production.json",
        {**PROD_BODIES,
         "inert2.md": '---\npaths:\n  - "scripts/**"\nalwaysApply: false\n---\n# f\n'}) == FAIL)

case('RS S4 INLINE universal `paths: ["**"]` FAILS '
     "(the parser bug that let this pass)",
     lambda: _scope_raw("production.json",
        {**PROD_BODIES, "univ_inline.md": '---\npaths: ["**"]\n---\n# fixture\n'}) == FAIL)

case('RS S4 BLOCK-LIST universal `paths:\\n  - "**"` FAILS',
     lambda: _scope_raw("production.json",
        {**PROD_BODIES, "univ_block.md": '---\npaths:\n  - "**"\n---\n# fixture\n'}) == FAIL)

case('RS INLINE nondegenerate list `paths: ["Slides/**"]` PASSES',
     lambda: _scope_raw("production.json",
        {**PROD_BODIES,
         "ok_inline.md": '---\npaths: ["Slides/**", "Quarto/**"]\n---\n# f\n'}) == OK)

case('RS BLOCK-LIST nondegenerate `paths:\\n  - "Slides/**"` PASSES',
     lambda: _scope_raw("production.json",
        {**PROD_BODIES,
         "ok_block.md": '---\npaths:\n  - "Slides/**"\n  - "Quarto/**"\n---\n# f\n'}) == OK)

case("RS S3 SCALAR `paths: \"scripts/**\"` FAILS — paths must be a list",
     lambda: _scope_raw("production.json",
        {**PROD_BODIES, "scalar.md": '---\npaths: "scripts/**"\n---\n# fixture\n'}) == FAIL)

case("RS S3 EMPTY INLINE list `paths: []` FAILS",
     lambda: _scope_raw("production.json",
        {**PROD_BODIES, "empty_inline.md": '---\npaths: []\n---\n# fixture\n'}) == FAIL)

case("RS S3 empty block list (`paths:` with no items) FAILS",
     lambda: _scope_raw("production.json",
        {**PROD_BODIES, "empty_block.md": '---\npaths:\n---\n# fixture\n'}) == FAIL)

case("RS S0 unclosed frontmatter FAILS (not silently treated as absent)",
     lambda: _scope_raw("production.json",
        {**PROD_BODIES,
         "unclosed.md": '---\npaths: ["scripts/**"]\nno closing marker\n'}) == FAIL)

case("RS S5 unmatched pattern only WARNS (exit 0)",
     lambda: _scope_raw("production.json",
        {**PROD_BODIES,
         "future.md": '---\npaths:\n  - "does/not/exist/**/*.zz"\n---\n# f\n'}) == OK)


# ---------- 12. profiles on disk still describe the live rules ---------------

def _profiles_fresh() -> bool:
    return subprocess.run(
        [sys.executable, str(REPO / "eval" / "generate_profiles.py"), "--check"],
        capture_output=True, text=True).returncode == 0


case("GP eval/profiles/*.json match the rules currently on disk", _profiles_fresh)


# ---- 13. malformed SCALAR types: Void with a diagnostic, never a traceback ---
#
# `load_profile` used to do `p["mode"] not in MODES` before checking that
# `p["mode"]` was a string. `"mode": []` therefore raised
# `TypeError: unhashable type: 'list'` out of the instrument. A traceback is not
# a verdict.

BAD_SCALARS = [("list", []), ("object", {}), ("number", 7), ("bool", True),
               ("null", None), ("empty-string", "")]

def _scalar_void(field: str, value) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, UNCOND_5)
        pr = profile(tmp, UNCOND_5, {}, override={field: value})
        lg = log(tmp, wt, UNCOND_5, {})
        r = subprocess.run(
            [sys.executable, str(INSTR), "--verify", "--profile", str(pr),
             "--log", str(lg), "--worktree", str(wt), "--settle", "0.1",
             "--timeout", "4"], capture_output=True, text=True)
        return r.returncode, r.stderr


def _scalar_ok(field, label, value):
    rc, err = _scalar_void(field, value)
    return rc == VOID and "VOID:" in err and "Traceback" not in err


for _field in ("schema_version", "mode", "unregistered_trigger_policy", "arm",
               "stratum", "rules_dir", "profile_id"):
    for _label, _value in BAD_SCALARS:
        case(f"PV {_field} as {_label} -> Void with a diagnostic, no traceback",
             (lambda f=_field, l=_label, v=_value: _scalar_ok(f, l, v)))

case("PV the same malformed scalar is Void in check-rule-scoping too "
     "(shared validator)",
     lambda: _scope_bad_profile({"mode": []}) == VOID)


def _scope_bad_profile(override: dict) -> int:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        rd = tmp / "rules"; rd.mkdir(parents=True)
        for n in UNCOND_5:
            (rd / n).write_text("# fixture\n")
        pr = profile(tmp, UNCOND_5, {}, override=override)
        return subprocess.run(
            [sys.executable, str(SCOPE), "--profile", str(pr),
             "--rules-dir", str(rd)], capture_output=True, text=True).returncode


# ---- 14. record mode refuses unsafe paths BEFORE writing --------------------

def _record_refuses(log_from_wt=None, run_id="ok-run") -> tuple[bool, bool, bool]:
    """-> (worktree unchanged, verifier says Void, the refused log was not created).

    `log_from_wt` is a callable so the log path is built from THIS helper's own
    worktree. An earlier version took a prebuilt path from a different temp
    worktree, so the path was legitimately outside the tree under test and the
    recorder correctly accepted it — the harness was wrong, not the instrument.
    """
    import os
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, UNCOND_5)
        env = dict(os.environ)
        env["CLAUDE_CONFIG_DIR"] = str(tmp / "cfg")
        env.pop("CLAUDE_EVAL_LOG_DIR", None)
        before = {p for p in wt.rglob("*") if p.is_file()}

        log_arg = log_from_wt(wt) if log_from_wt else None
        # `--run-id=<v>` (not `--run-id <v>`) so a leading-dash value reaches the
        # program instead of being eaten by argparse as an option.
        cmd = [sys.executable, str(INSTR), "--record", f"--run-id={run_id}",
               "--worktree", str(wt)]
        if log_arg:
            cmd += ["--log", str(log_arg)]
        r = subprocess.run(cmd, input=json.dumps(
            {"hook_event_name": "InstructionsLoaded",
             "file_path": str(wt / ".claude/rules" / UNCOND_5[0]),
             "load_reason": "include"}),
            capture_output=True, text=True, env=env)

        after = {p for p in wt.rglob("*") if p.is_file()}
        clean = (before == after) and r.returncode == 0
        not_created = (log_arg is None) or (not pathlib.Path(log_arg).exists())

        pr = profile(tmp, UNCOND_5, {})
        v = subprocess.run(
            [sys.executable, str(INSTR), "--verify", "--profile", str(pr),
             "--worktree", str(wt), f"--run-id={run_id}", "--settle", "0.1",
             "--timeout", "2"], capture_output=True, text=True, env=env)
        return clean, v.returncode == VOID, not_created


INSIDE_LOG = lambda wt: wt / ".claude" / "state" / "instructions-loaded.jsonl"

case("REC an in-worktree --log creates NO file and the recorder still exits 0",
     lambda: _record_refuses(log_from_wt=INSIDE_LOG) == (True, True, True))

case("REC after an in-worktree --log refusal the VERIFIER returns Void",
     lambda: _record_refuses(log_from_wt=INSIDE_LOG)[1])

case("REC verify mode does NOT get the record-mode exit-0 exemption",
     lambda: _verify_inside_log_is_void())


def _verify_inside_log_is_void() -> int:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, UNCOND_5)
        inside = wt / ".claude" / "state" / "il.jsonl"
        inside.parent.mkdir(parents=True, exist_ok=True)
        inside.write_text("")
        return run_instr(profile(tmp, UNCOND_5, {}), inside, wt) == VOID


for _bad_id in ("../escape", "a/b", "..", "", "x\\y", "-lead", "a" * 80,
                "with space", "sub/../dir"):
    case(f"REC unsafe run-id {_bad_id!r} writes nothing anywhere",
         (lambda rid=_bad_id: _record_refuses(run_id=rid) == (True, True, True)))


def _safe_run_id_still_works() -> bool:
    clean, void, _ = _record_refuses(run_id="run-001")
    # A SAFE id writes outside the worktree: the tree stays clean, and the
    # verifier now DOES find a log, so it is no longer Void.
    return clean and not void


case("REC a safe run-id writes outside the worktree and IS observed",
     _safe_run_id_still_works)


# ---- 15. external trigger paths are Void, before any policy -----------------

def _trigger(tfp_maker, policy="permit-and-report") -> int:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, UNCOND_5 + [NEVER, "quality-gates.md"])
        pr = profile(tmp, UNCOND_5, {}, "evaluation-run", [NEVER], policy)
        lg = log(tmp, wt, UNCOND_5, {}, extra=[{
            "hook_event_name": "InstructionsLoaded",
            "file_path": str(wt / ".claude/rules/quality-gates.md"),
            "load_reason": "path_glob_match",
            "trigger_file_path": tfp_maker(tmp, wt)}])
        return run_instr(pr, lg, wt)


case("TRG absolute EXTERNAL trigger path is Void, not permit-and-report",
     lambda: _trigger(lambda tmp, wt: "/etc/hosts") == VOID)

case("TRG ../ traversal trigger path is Void",
     lambda: _trigger(lambda tmp, wt: str(wt / ".." / "escape.R")) == VOID)

def _symlink_escape(tmp, wt):
    outside = tmp / "outside"; outside.mkdir(exist_ok=True)
    (outside / "target.R").write_text("# fixture\n")
    link = wt / "link.R"
    if not link.exists():
        link.symlink_to(outside / "target.R")
    return str(link)


case("TRG symlink escaping the worktree is Void (resolved, not lexical)",
     lambda: _trigger(_symlink_escape) == VOID)

case("TRG a valid IN-worktree unregistered trigger is permitted and reported",
     lambda: _trigger(lambda tmp, wt: str(wt / "scripts/R/03_analyze.R")) == OK)

case("TRG the same in-worktree unregistered trigger FAILS under policy=fail",
     lambda: _trigger(lambda tmp, wt: str(wt / "scripts/R/03_analyze.R"),
                      policy="fail") == FAIL)


# ---- 16. X1 secondary invariants -------------------------------------------

SEC_LAZY = {MG: {"min_occurrences": 1, "trigger_must_match": X1_PATHS}}


def _secondary(lazy_events: dict, arm="treatment") -> int:
    if arm == "treatment":
        return _arm(UNCOND_4, {}, UNCOND_4, lazy_events, mode="evaluation-run",
                    global_forbidden=(NEVER,), policy="permit-and-report",
                    startup_forbidden=(NEVER, MG), arm="treatment",
                    stratum="secondary", lazy_required=SEC_LAZY,
                    expected_paths={MG: X1_PATHS})
    return _arm(UNCOND_5, {}, UNCOND_5, lazy_events, mode="evaluation-run",
                global_forbidden=(NEVER,), policy="permit-and-report",
                startup_forbidden=(NEVER,), arm="baseline",
                stratum="secondary", lazy_forbidden=[MG])


case("SEC treatment secondary that NEVER loads meta-governance FAILS",
     lambda: _secondary({"Slides/Lecture01.tex": ["quality-gates.md"]}) == FAIL)

case("SEC treatment secondary loading it on ONE valid treatment path PASSES",
     lambda: _secondary({"guide/workflow-guide.qmd": [MG]}) == OK)

case("SEC treatment secondary loading it on a NON-treatment path FAILS",
     lambda: _secondary({"Slides/Lecture01.tex": [MG]}) == FAIL)

case("SEC treatment secondary loading it on BOTH a valid and an invalid path FAILS",
     lambda: _secondary({"guide/workflow-guide.qmd": [MG],
                         "Slides/Lecture01.tex": [MG]}) == FAIL)

case("SEC baseline secondary reloading it lazily FAILS (lazy_forbidden)",
     lambda: _secondary({"guide/workflow-guide.qmd": [MG]}, arm="baseline") == FAIL)

case("SEC baseline secondary with no lazy reload PASSES",
     lambda: _secondary({"guide/workflow-guide.qmd": ["quality-gates.md"]},
                        arm="baseline") == OK)


# ---- 17. S6: the exact nine-path treatment ---------------------------------

def _scope_paths(paths: list[str]) -> int:
    """meta-governance.md carrying exactly `paths`, scored by the treatment profile."""
    with tempfile.TemporaryDirectory() as td:
        rd = pathlib.Path(td) / "rules"; rd.mkdir(parents=True)
        for n in UNCOND_4:
            (rd / n).write_text("# fixture\n")
        body = "---\npaths:\n" + "".join(f'  - "{p}"\n' for p in paths) + "---\n# f\n"
        (rd / MG).write_text(body)
        return subprocess.run(
            [sys.executable, str(SCOPE), "--profile",
             str(PROFILES / "x1-treatment.json"), "--rules-dir", str(rd)],
            capture_output=True, text=True).returncode


case("S6 the OLD two-path treatment fixture now FAILS "
     "(it satisfied S2/S3/S4 and was accepted as the treatment)",
     lambda: _scope_paths([".claude/**", "templates/**"]) == FAIL)

case("S6 the complete nine-path treatment PASSES",
     lambda: _scope_paths(X1_PATHS) == OK)

case("S6 nine paths in a different ORDER still PASSES (set equality)",
     lambda: _scope_paths(list(reversed(X1_PATHS))) == OK)

case("S6 one path MISSING FAILS", lambda: _scope_paths(X1_PATHS[:-1]) == FAIL)

case("S6 one EXTRA path FAILS",
     lambda: _scope_paths(X1_PATHS + ["Slides/**"]) == FAIL)

case("S6 a DUPLICATED path FAILS",
     lambda: _scope_paths(X1_PATHS + [".claude/**"]) == FAIL)

case("S6 a SUBSTITUTED path FAILS",
     lambda: _scope_paths([p for p in X1_PATHS if p != "guide/**"] + ["docs/**"]) == FAIL)


def _scope_without_mg(body: str | None) -> int:
    """The treatment profile scored against a tree where meta-governance.md is
    absent, or present but unscoped. `body=None` omits the file entirely."""
    with tempfile.TemporaryDirectory() as td:
        rd = pathlib.Path(td) / "rules"; rd.mkdir(parents=True)
        for n in UNCOND_4:
            (rd / n).write_text("# fixture\n")
        if body is not None:
            (rd / MG).write_text(body)
        return subprocess.run(
            [sys.executable, str(SCOPE), "--profile",
             str(PROFILES / "x1-treatment.json"), "--rules-dir", str(rd)],
            capture_output=True, text=True).returncode


case("S6 expected treatment rule ABSENT entirely FAILS",
     lambda: _scope_without_mg(None) == FAIL)

case("S6 expected treatment rule present but with NO paths: FAILS",
     lambda: _scope_without_mg("# no frontmatter\n") == FAIL)


def _scope_uses_given_rules_dir() -> bool:
    """The absent-rule failure must come from the SCANNED --rules-dir, never
    from the public repo's own .claude/rules/ (where meta-governance.md does
    exist). If the check silently fell back, this case would pass by accident."""
    with tempfile.TemporaryDirectory() as td:
        rd = pathlib.Path(td) / "rules"; rd.mkdir(parents=True)
        for n in UNCOND_4:
            (rd / n).write_text("# fixture\n")
        r = subprocess.run(
            [sys.executable, str(SCOPE), "--profile",
             str(PROFILES / "x1-treatment.json"), "--rules-dir", str(rd)],
            capture_output=True, text=True)
        return (r.returncode == FAIL and "ABSENT from" in r.stdout
                and str(rd) in r.stdout
                and str(REPO / ".claude" / "rules") not in r.stdout)


case("S6 the absence is judged against the scanned --rules-dir, not the repo's",
     _scope_uses_given_rules_dir)


# ---- 18. settings parity and session accounting ----------------------------

case("SET eval/settings.eval.json satisfies the registered contract",
     lambda: subprocess.run(
         [sys.executable, str(REPO / "eval" / "check_settings_parity.py")],
         capture_output=True, text=True).returncode == 0)


def _accounting() -> bool:
    r = subprocess.run([sys.executable, str(REPO / "eval" / "check_accounting.py"),
                        "--json"], capture_output=True, text=True)
    if r.returncode != 0:
        return False
    d = json.loads(r.stdout)
    return (d["maximum_total"] == 51 and d["matrix_failure_total"] == 43
            and d["analyzed_behavioural"] == 44 and d["excluded_smoke"] == 4
            and d["unscored_probes"] == 3
            and d["per_block"]["x2-behavioural"] == 8)


case("ACC session accounting derives 51 max / 43 on matrix failure, X2 = 8",
     _accounting)


def main() -> int:
    width = max(len(n) for n, _ in CASES)
    failed = 0
    print(f"{len(CASES)} deterministic synthetic cases "
          f"(no live session, no real ~/.claude)\n")
    for name, fn in CASES:
        try:
            ok = bool(fn())
        except Exception as e:
            ok, name = False, f"{name}  [raised {type(e).__name__}: {e}]"
        print(f"  {'PASS' if ok else 'FAIL'}  {name:<{width}}")
        failed += not ok
    print(f"\n{len(CASES) - failed}/{len(CASES)} cases behaved as specified")
    if failed:
        print("An instrument did not behave as specified.", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
