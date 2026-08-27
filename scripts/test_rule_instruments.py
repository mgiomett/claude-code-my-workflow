#!/usr/bin/env python3
"""
test_rule_instruments.py — deterministic synthetic regression tests for the two
profile-driven rule-loading instruments.

The point is that the SAME verifier code must score both X1 arms correctly,
with only `--profile` differing. Both instruments previously hardcoded
production state and would have rejected the X1 treatment by construction.

Nothing here touches a real session, a real `~/.claude`, or the live repo: every
case builds a synthetic worktree and a synthetic event log in a temp dir.

    python3 scripts/test_rule_instruments.py

Exit 0 = the positive baselines passed and every negative case produced the
expected non-zero outcome. Exit 1 = at least one case misbehaved.

Scope: these tests exercise the verifiers. They do not establish that any
profile describes the live repository, and they are not a substitute for a live
`InstructionsLoaded` session, which has NOT been run.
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
TRIG_R = "scripts/R/03_analyze.R"
LAZY_R = ["content-invariants.md", "inference-robustness.md",
          "knowledge-base-template.md", "orchestrator-research.md",
          "quality-gates.md", "r-code-conventions.md",
          "replication-protocol.md", "tikz-measurement.md"]


def profile(tmp: pathlib.Path, uncond: list[str], lazy: list[str],
            forbidden_startup=("cross-artifact-review.md",)) -> pathlib.Path:
    d = {"schema_version": "1.0.0", "profile_id": "synthetic",
         "description": "test fixture", "rules_dir": ".claude/rules",
         "startup": {"required": sorted(uncond), "forbidden": sorted(forbidden_startup)},
         "unconditional": {k: RAT for k in sorted(uncond)},
         "triggers": {TRIG_R: {"required": sorted(lazy),
                               "forbidden": sorted(forbidden_startup)}}}
    p = tmp / "profile.json"
    p.write_text(json.dumps(d, indent=1))
    return p


def worktree(tmp: pathlib.Path, rule_names: list[str]) -> pathlib.Path:
    wt = tmp / "wt"
    (wt / ".claude" / "rules").mkdir(parents=True, exist_ok=True)
    (wt / "scripts" / "R").mkdir(parents=True, exist_ok=True)
    (wt / "scripts" / "R" / "03_analyze.R").write_text("# fixture\n")
    for n in rule_names:
        (wt / ".claude" / "rules" / n).write_text("# fixture\n")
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


# ---------- InstructionsLoaded: positive baselines -------------------------
def _arm(uncond, lazy_names, log_startup, log_lazy, extra=None, timeout="4"):
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = worktree(tmp, sorted(set(uncond + lazy_names + log_startup
                                      + [n for v in log_lazy.values() for n in v]
                                      + ["cross-artifact-review.md"])))
        pr = profile(tmp, uncond, lazy_names)
        lg = log(tmp, wt, log_startup, log_lazy, extra)
        return run_instr(pr, lg, wt, timeout=timeout)


case("IL production profile: exact startup + exact lazy set succeeds",
     lambda: _arm(UNCOND_5, LAZY_R, UNCOND_5, {TRIG_R: LAZY_R}) == OK)

case("IL X1 BASELINE (meta-governance unconditional) succeeds",
     lambda: _arm(UNCOND_5, LAZY_R, UNCOND_5, {TRIG_R: LAZY_R}) == OK)

case("IL X1 TREATMENT (meta-governance absent at startup) succeeds "
     "— same verifier, different profile",
     lambda: _arm(UNCOND_4, LAZY_R, UNCOND_4, {TRIG_R: LAZY_R}) == OK)

# ---------- InstructionsLoaded: VOID paths ---------------------------------
def _empty_log():
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); wt = worktree(tmp, UNCOND_5)
        pr = profile(tmp, UNCOND_5, LAZY_R)
        lg = tmp / "events.jsonl"; lg.write_text("")
        return run_instr(pr, lg, wt)


case("IL empty log returns VOID, not success", lambda: _empty_log() == VOID)

def _missing_log():
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); wt = worktree(tmp, UNCOND_5)
        pr = profile(tmp, UNCOND_5, LAZY_R)
        return run_instr(pr, tmp / "nope.jsonl", wt)


case("IL absent log returns VOID", lambda: _missing_log() == VOID)

def _unsettled():
    """A log that keeps growing during the settle window must time out to VOID."""
    import threading, time
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); wt = worktree(tmp, UNCOND_5)
        pr = profile(tmp, UNCOND_5, LAZY_R)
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
        pr = profile(tmp, UNCOND_5, LAZY_R)
        lg = log(tmp, wt, UNCOND_5, {TRIG_R: LAZY_R})
        with lg.open("a") as fh:
            fh.write("{not json\n")
        return run_instr(pr, lg, wt)


case("IL malformed JSON line returns VOID", lambda: _malformed() == VOID)

def _no_filepath():
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); wt = worktree(tmp, UNCOND_5)
        pr = profile(tmp, UNCOND_5, LAZY_R)
        lg = log(tmp, wt, UNCOND_5, {TRIG_R: LAZY_R},
                 extra=[{"hook_event_name": "InstructionsLoaded",
                         "load_reason": "include"}])
        return run_instr(pr, lg, wt)


case("IL event without file_path returns VOID", lambda: _no_filepath() == VOID)

# ---------- InstructionsLoaded: FAIL paths ---------------------------------
case("IL missing expected startup rule FAILS",
     lambda: _arm(UNCOND_5, LAZY_R, UNCOND_5[:-1], {TRIG_R: LAZY_R}) == FAIL)

case("IL unexpected extra startup rule FAILS",
     lambda: _arm(UNCOND_5, LAZY_R, UNCOND_5 + ["quality-gates.md"],
                  {TRIG_R: LAZY_R}) == FAIL)

case("IL forbidden startup rule (cross-artifact-review) FAILS",
     lambda: _arm(UNCOND_5, LAZY_R, UNCOND_5 + ["cross-artifact-review.md"],
                  {TRIG_R: LAZY_R}) == FAIL)

case("IL correct lazy rule under the WRONG trigger FAILS",
     lambda: _arm(UNCOND_5, LAZY_R, UNCOND_5,
                  {"scripts/R/03_analyze.R": LAZY_R[:-1],
                   ".claude/rules/quality-gates.md": [LAZY_R[-1]]}) == FAIL)

case("IL extra lazy rule for the tested trigger FAILS (exact set, not subset)",
     lambda: _arm(UNCOND_5, LAZY_R, UNCOND_5,
                  {TRIG_R: LAZY_R + ["summary-parity.md"]}) == FAIL)

case("IL treatment profile scored against BASELINE events FAILS "
     "— proves the profile, not the code, decides",
     lambda: _arm(UNCOND_4, LAZY_R, UNCOND_5, {TRIG_R: LAZY_R}) == FAIL)

def _out_of_worktree():
    """Documented rule: out-of-worktree rule events are IGNORED, not failed."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); wt = worktree(tmp, UNCOND_5 + LAZY_R)
        other = tmp / "elsewhere" / ".claude" / "rules"
        other.mkdir(parents=True)
        (other / "user-scope.md").write_text("#\n")
        pr = profile(tmp, UNCOND_5, LAZY_R)
        lg = log(tmp, wt, UNCOND_5, {TRIG_R: LAZY_R},
                 extra=[{"hook_event_name": "InstructionsLoaded",
                         "file_path": str(other / "user-scope.md"),
                         "load_reason": "include"}])
        return run_instr(pr, lg, wt)


case("IL out-of-worktree rule event is IGNORED (documented), still passes",
     lambda: _out_of_worktree() == OK)


# ---------- check-rule-scoping: profile-driven allowlist -------------------
def _scope(profile_name: str, rules: dict[str, str | None]) -> int:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        rd = tmp / "rules"; rd.mkdir()
        for name, paths in rules.items():
            body = "# fixture\n"
            if paths:
                body = "---\npaths:\n" + "".join(f'  - "{p}"\n' for p in paths) + "---\n" + body
            (rd / name).write_text(body)
        return subprocess.run(
            [sys.executable, str(SCOPE), "--profile", str(PROFILES / profile_name),
             "--rules-dir", str(rd)], capture_output=True, text=True).returncode


PROD_RULES = {n: None for n in UNCOND_5}
TREAT_RULES = {**{n: None for n in UNCOND_4},
               "meta-governance.md": [".claude/**", "templates/**"]}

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

def _scope_raw(profile_name: str, files: dict[str, str]) -> int:
    """Write rule bodies verbatim, so inert-key fixtures are exact."""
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

case("RS S4 degenerate universal scope `paths: [\"**\"]` FAILS",
     lambda: _scope_raw("production.json",
        {**PROD_BODIES, "univ.md": '---\npaths:\n  - "**"\n---\n# fixture\n'}) == FAIL)

case("RS S3 empty paths: list FAILS",
     lambda: _scope_raw("production.json",
        {**PROD_BODIES, "empty.md": '---\npaths:\n---\n# fixture\n'}) == FAIL)

case("RS S5 unmatched pattern only WARNS (exit 0)",
     lambda: _scope_raw("production.json",
        {**PROD_BODIES,
         "future.md": '---\npaths:\n  - "does/not/exist/**/*.zz"\n---\n# f\n'}) == OK)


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
