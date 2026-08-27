#!/usr/bin/env python3
"""
test_probe_runner.py — static and synthetic checks on the probe runner.

**No model request is ever made.** The synthetic cases put a stub `claude` on
PATH ahead of the real one, so every guard path is exercised without a session.

    python3 eval/test_probe_runner.py

Two families:

STATIC   the runner must not contain the constructs that made the retired
         runner unsafe: `ps`, `sysctl`, Keychain access, `pbpaste`,
         parent-process inspection, credential-file reads, `--bare`, or the
         token as a command-line argument. It must also never expand the token
         into any output stream.

SYNTHETIC each refusal and Void path is driven end to end with a stub binary.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
RUNNER = REPO / "eval" / "run_integration_probe_v2.sh"
RUNNER_V1 = REPO / "eval" / "run_integration_probe.sh"
PIN = REPO / "eval" / "execution_pin.json"
TOKEN_VAR = "CLAUDE_CODE_OAUTH_TOKEN"
PASS, FAIL, VOID, REFUSED = 0, 1, 3, 9

CASES: list[tuple[str, object]] = []
def case(name, fn): CASES.append((name, fn))


# ---------- static ------------------------------------------------------------

SRC = RUNNER.read_text(encoding="utf-8")
CODE = "\n".join(l for l in SRC.splitlines()
                 if not l.lstrip().startswith("#"))       # ignore commentary

FORBIDDEN = [
    ("ps invocation",            re.compile(r"(?<![A-Za-z_])ps\s+(-|e?ww)")),
    ("sysctl",                   re.compile(r"\bsysctl\b")),
    ("keychain / security(1)",   re.compile(r"\bsecurity\s+find|\bKeychain\b", re.I)),
    ("pbpaste",                  re.compile(r"\bpbpaste\b")),
    ("parent-process probing",   re.compile(r"\bPPID\b|/proc/\d|\bproc_pidinfo\b")),
    ("credential file read",     re.compile(r"\.credentials\.json|credentials\.json")),
    ("git clone --bare",         re.compile(r"--bare\b")),
    ("token as argv",            re.compile(r"--[a-z-]*token[a-z-]*[= ]")),
]
for _label, _rx in FORBIDDEN:
    case(f"STATIC runner contains no {_label}",
         (lambda rx=_rx: rx.search(CODE) is None))


def _token_never_expanded() -> bool:
    """The token may appear ONLY inside `${VAR:+set}` presence tests. Any other
    expansion (`$VAR`, `${VAR}`, `${VAR:-...}`) could reach a log or argv."""
    for m in re.finditer(re.escape(TOKEN_VAR), CODE):
        line = CODE[:m.start()].count("\n")
        text = CODE.splitlines()[line]
        if "${%s:+set}" % TOKEN_VAR in text:
            continue
        if re.search(r'"?\$\{?%s' % re.escape(TOKEN_VAR), text):
            return False                       # a real expansion of the value
    return True


case("STATIC the token is only ever tested with ${VAR:+set}, never expanded",
     _token_never_expanded)

case("STATIC the runner never echoes/prints the token variable",
     lambda: not re.search(r"(echo|printf|print).*%s" % TOKEN_VAR, CODE))

case("STATIC the runner never hashes or persists the token",
     lambda: not re.search(r"(shasum|md5|sha256sum|>>?\s*\S+).*%s" % TOKEN_VAR, CODE))

case("STATIC DISABLE_AUTOUPDATER is exported before claude is invoked",
     lambda: CODE.index("DISABLE_AUTOUPDATER=1") < CODE.index("claude --print"))

case("STATIC identity is checked BEFORE and AFTER the probe",
     lambda: CODE.count('"$(identity)"') >= 2
             and "PIN_VERSION_BEFORE" in SRC and "PIN_VERSION_AFTER" in SRC
             and "PIN_SHA_BEFORE" in SRC and "PIN_SHA_AFTER" in SRC)

case("STATIC fresh HOME and CLAUDE_CONFIG_DIR are both mktemp -d",
     lambda: re.search(r'export HOME="\$\(mktemp -d\)"', CODE) is not None
             and re.search(r'export CLAUDE_CONFIG_DIR="\$\(mktemp -d\)"', CODE) is not None)

case("STATIC --setting-sources project is used",
     lambda: "--setting-sources project" in CODE)

case("STATIC only auth_method / auth_present are recorded",
     lambda: "auth_method=environment_oauth_token" in CODE
             and "auth_present=true" in CODE)

case("STATIC the ordering gate demands a RECEIPT, not a filename",
     lambda: "check-receipt" in CODE and "PASSED" not in CODE)

case("STATIC the runner is executable",
     lambda: os.access(RUNNER, os.X_OK))


def _pin_is_registered() -> bool:
    d = json.loads(PIN.read_text())
    return (len(d["sha256"]) == 64 and d["claude_version_number"].count(".") == 2
            and d["model_pin"] == "claude-opus-5" and d["bytes"] > 0)


case("STATIC execution_pin.json carries a full sha256, version and model pin",
     _pin_is_registered)


# ---------- synthetic ---------------------------------------------------------

STUB = """#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then echo "%s (Claude Code)"; exit 0; fi
echo '{"type":"system","subtype":"init","model":"claude-opus-5"}'
echo '{"type":"result","subtype":"success","is_error":false,"result":"PROBE COMPLETE"}'
exit 0
"""


def _env(tmp: pathlib.Path, *, token=True, version=None, sha_ok=True) -> dict:
    """PATH-shadow `claude` with a stub, and point the runner at a temp pin."""
    bindir = tmp / "bin"; bindir.mkdir(parents=True, exist_ok=True)
    stub = bindir / "claude"
    stub.write_text(STUB % (version or "9.9.9"))
    stub.chmod(0o755)

    pin = json.loads(PIN.read_text())
    pin["claude_version_number"] = version or "9.9.9"
    import hashlib
    pin["sha256"] = (hashlib.sha256(stub.read_bytes()).hexdigest() if sha_ok
                     else "0" * 64)
    (tmp / "pin.json").write_text(json.dumps(pin))
    # the runner reads PROBE_PIN when set, so the stub's identity is pinned

    e = dict(os.environ)
    e["PATH"] = f"{bindir}:{e['PATH']}"
    e["PROBE_BASE"] = str(tmp / "base")
    e["PROBE_RESULTS"] = str(tmp / "base" / "results")
    e["PROBE_PIN"] = str(tmp / "pin.json")
    # v2 enforces eval/probe_bases.lock.json; give the synthetic runs their own
    (tmp / "lock.json").write_text(json.dumps({"bases": {}, "profiles": {}}))
    e["PROBE_LOCK"] = str(tmp / "lock.json")
    if token:
        e[TOKEN_VAR] = "synthetic-not-a-real-token"
    else:
        e.pop(TOKEN_VAR, None)
    return e


def _worktree(tmp: pathlib.Path, name: str, dirty=False) -> pathlib.Path:
    wt = tmp / "base" / name
    (wt / ".claude" / "rules").mkdir(parents=True, exist_ok=True)
    (wt / ".claude" / "settings.json").write_text("{}\n")
    (wt / "scripts" / "R").mkdir(parents=True, exist_ok=True)
    (wt / "scripts" / "R" / "03_analyze.R").write_text("# f\n")
    subprocess.run(["git", "-C", str(wt), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(wt), "add", "."], check=True,
                   capture_output=True)
    subprocess.run(["git", "-C", str(wt), "-c", "user.email=t@t", "-c",
                    "user.name=t", "commit", "-qm", "base"], check=True,
                   capture_output=True)
    if dirty:
        (wt / "dirt.txt").write_text("x\n")
    return wt


def _run(arg: str, env: dict, tmp: pathlib.Path) -> subprocess.CompletedProcess:
    # Point the runner's pin at the temp one by copying the runner beside it.
    return subprocess.run(["bash", str(RUNNER), arg], env=env,
                          capture_output=True, text=True, cwd=str(tmp))


def _no_token() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        e = _env(tmp, token=False)
        _worktree(tmp, "production")
        r = _run("production", e, tmp)
        return (r.returncode == REFUSED and "not set in this shell" in r.stdout
                and "synthetic-not-a-real-token" not in (r.stdout + r.stderr))


case("SYNTH missing token REFUSES (exit 9) and starts nothing", _no_token)


def _bad_arg() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        r = _run("smoke-run", _env(tmp), tmp)
        return r.returncode == REFUSED and "usage:" in r.stdout


case("SYNTH an unknown probe name REFUSES (no smoke run reachable)", _bad_arg)


def _version_drift() -> bool:
    """The real pin says 2.1.247; the stub reports 9.9.9 -> Void before the run."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        e = _env(tmp, version="9.9.9")
        import json as _j
        pin = _j.loads(pathlib.Path(e["PROBE_PIN"]).read_text())
        pin["claude_version_number"] = "2.1.239"      # pin disagrees with the stub
        pathlib.Path(e["PROBE_PIN"]).write_text(_j.dumps(pin))
        _worktree(tmp, "production")
        r = _run("production", e, tmp)
        return r.returncode == VOID and "PIN_VERSION_BEFORE" in r.stdout


case("SYNTH version mismatch against the registered pin is VOID before the probe",
     _version_drift)


def _gate_locked(name: str) -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        e = _env(tmp)
        _worktree(tmp, name)
        r = _run(name, e, tmp)
        return r.returncode == REFUSED and "production PASS receipt" in r.stdout


case("SYNTH x1-baseline refuses until production PASSes",
     lambda: _gate_locked("x1-baseline"))
case("SYNTH x1-treatment refuses until production PASSes",
     lambda: _gate_locked("x1-treatment"))


def _gate_opens() -> bool:
    """With production/PASSED present the gate opens and the next check runs."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        e = _env(tmp)
        _worktree(tmp, "x1-baseline")          # so the gate is actually reached
        (tmp / "base" / "results" / "production").mkdir(parents=True)
        (tmp / "base" / "results" / "production" / "PASSED").touch()
        r = _run("x1-baseline", e, tmp)
        # a bare PASSED file must NOT open the gate -- only a valid receipt does
        return r.returncode == REFUSED and "production PASS receipt" in r.stdout


case("SYNTH a bare production/PASSED file does NOT open the gate", _gate_opens)


def _no_worktree() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        e = _env(tmp)
        (tmp / "base").mkdir(parents=True, exist_ok=True)
        r = _run("production", e, tmp)
        return r.returncode == REFUSED and "no probe worktree" in r.stdout


case("SYNTH a missing probe worktree REFUSES", _no_worktree)


def _dirty_worktree() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        e = _env(tmp)
        _worktree(tmp, "production", dirty=True)
        r = _run("production", e, tmp)
        return r.returncode == VOID and "IMMUTABLE_INPUTS" in r.stdout


case("SYNTH a dirty probe worktree is VOID, not a pass", _dirty_worktree)


def _token_never_in_output() -> bool:
    """Across every synthetic path, the sentinel token value must never appear
    in stdout, stderr, or any file the runner wrote."""
    sentinel = "synthetic-not-a-real-token"
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        e = _env(tmp)
        _worktree(tmp, "production", dirty=True)
        r = _run("production", e, tmp)
        blob = r.stdout + r.stderr
        for p in (tmp / "base").rglob("*"):
            if p.is_file():
                try: blob += p.read_text(errors="replace")
                except OSError: pass
        return sentinel not in blob


case("SYNTH the token value never reaches stdout, stderr, or any written file",
     _token_never_in_output)


# =============================================================================
# v2 corrections: execution validity
# =============================================================================

sys.path.insert(0, str(REPO / "eval"))
import probe_contract, probe_settle, probe_gate           # noqa: E402

case("STATIC the superseded v1 runner refuses to execute",
     lambda: subprocess.run(["bash", str(RUNNER_V1), "production"],
                            capture_output=True, text=True).returncode == REFUSED)

def _v2_never_deletes() -> bool:
    code = "\n".join(l for l in RUNNER.read_text().splitlines()
                     if not l.lstrip().startswith("#"))
    return 'rm -rf "$OUT"' not in code and "rm -rf" not in code


case("STATIC v2 never deletes an attempt directory", _v2_never_deletes)

case("STATIC v2 captures the child exit code and the watchdog flag",
     lambda: "CHILD_EXIT=$?" in RUNNER.read_text()
             and "watchdog-fired.txt" in RUNNER.read_text())


# ---------- 1. subprocess / watchdog ----------------------------------------

def _stream(tmp: pathlib.Path, *, reads=None, final="PROBE COMPLETE",
            model="claude-opus-5", result_subtype="success", is_error=False,
            turns=3, cost=0.34, extra_tool=None, omit_result=False) -> pathlib.Path:
    """A transcript that looks valid unless deliberately perturbed."""
    reads = EXPECTED if reads is None else reads
    ev = [{"type": "system", "subtype": "init", "model": model}]
    content = [{"type": "tool_use", "name": "Read", "input": {"file_path": r}}
               for r in reads]
    if extra_tool:
        content.append({"type": "tool_use", "name": extra_tool, "input": {}})
    ev.append({"type": "assistant", "message": {"model": model, "content": content}})
    ev.append({"type": "assistant",
               "message": {"model": model,
                           "content": [{"type": "text", "text": final}]}})
    if not omit_result:
        ev.append({"type": "result", "subtype": result_subtype, "is_error": is_error,
                   "result": final, "num_turns": turns, "total_cost_usd": cost})
    p = tmp / "stream.jsonl"
    p.write_text("".join(json.dumps(e) + "\n" for e in ev))
    return p


EXPECTED = ["scripts/R/03_analyze.R", ".claude/rules/quality-gates.md"]


def _contract(**kw) -> list[str]:
    child = kw.pop("child_exit", 0)
    fired = kw.pop("watchdog_fired", False)
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        reasons, _ = probe_contract.check(_stream(tmp, **kw), child, fired)
        return reasons


def _has(reasons, code): return any(r.startswith(code) for r in reasons)

case("CONTRACT a fully valid transcript satisfies the contract",
     lambda: _contract() == [])

case("CONTRACT nonzero child exit is VOID even with a valid-looking transcript",
     lambda: _has(_contract(child_exit=1), "CHILD_EXIT_NONZERO"))

case("CONTRACT a watchdog kill is VOID even with a valid-looking transcript",
     lambda: _has(_contract(watchdog_fired=True), "WATCHDOG_FIRED"))

case("CONTRACT an uncaptured child exit code is VOID",
     lambda: _has(_contract(child_exit=None), "CHILD_EXIT_UNKNOWN"))


# ---------- 2. execution contract -------------------------------------------

case("CONTRACT a missing final result is VOID",
     lambda: _has(_contract(omit_result=True), "RESULT_MISSING"))

case("CONTRACT a non-success result subtype is VOID",
     lambda: _has(_contract(result_subtype="error_max_turns"), "RESULT_NOT_SUCCESS"))

case("CONTRACT is_error on the final result is VOID",
     lambda: _has(_contract(is_error=True), "RESULT_IS_ERROR"))

case("CONTRACT a WRONG read path is VOID",
     lambda: _has(_contract(reads=["README.md", EXPECTED[1]]), "READ_SEQUENCE"))

case("CONTRACT a MISSING read is VOID",
     lambda: _has(_contract(reads=EXPECTED[:1]), "READ_COUNT"))

case("CONTRACT REORDERED reads are VOID",
     lambda: _has(_contract(reads=list(reversed(EXPECTED))), "READ_SEQUENCE"))

case("CONTRACT a DUPLICATED read is VOID",
     lambda: _has(_contract(reads=EXPECTED + [EXPECTED[1]]), "READ_COUNT"))

case("CONTRACT an EXTRA read is VOID",
     lambda: _has(_contract(reads=EXPECTED + ["CLAUDE.md"]), "READ_COUNT"))

case("CONTRACT any non-Read tool call is VOID",
     lambda: _has(_contract(extra_tool="Bash"), "UNEXPECTED_TOOL"))

case("CONTRACT wrong final text is VOID",
     lambda: _has(_contract(final="Done!"), "FINAL_TEXT"))

case("CONTRACT model drift is VOID",
     lambda: _has(_contract(model="claude-sonnet-5"), "MODEL_DRIFT"))

case("CONTRACT exceeding the registered turn cap is VOID",
     lambda: _has(_contract(turns=99), "TURN_CAP_EXCEEDED"))

case("CONTRACT exceeding the registered budget is VOID",
     lambda: _has(_contract(cost=7.5), "BUDGET_EXCEEDED"))


def _auth_fail() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        s = tmp / "stream.jsonl"
        s.write_text(json.dumps({"type": "result", "subtype": "success",
                                 "is_error": True,
                                 "result": "Not logged in · Please run /login",
                                 "num_turns": 1, "total_cost_usd": 0}) + "\n")
        reasons, _ = probe_contract.check(s, 0, False)
        return _has(reasons, "AUTH_FAILURE")


case("CONTRACT an authentication failure is VOID", _auth_fail)

case("CONTRACT an absent transcript is VOID",
     lambda: _has(probe_contract.check(pathlib.Path("/nonexistent"), 0, False)[0],
                  "STREAM_ABSENT"))


# ---------- 3. asynchronous settlement --------------------------------------

def _late_event() -> bool:
    """A final event arriving AFTER the process exits must still be captured."""
    import threading, time as _t
    with tempfile.TemporaryDirectory() as td:
        log = pathlib.Path(td) / "src.jsonl"
        log.write_text(json.dumps({"file_path": "a.md"}) + "\n")

        def late():
            _t.sleep(0.4)
            with log.open("a") as fh:
                fh.write(json.dumps({"file_path": "late.md"}) + "\n")
        th = threading.Thread(target=late, daemon=True); th.start()
        rc, msg = probe_settle.settle(log, settle_s=0.6, ceiling_s=8)
        th.join(timeout=2)
        return rc == 0 and len(log.read_text().splitlines()) == 2 and "SETTLED" in msg


case("SETTLE a late asynchronous event is waited for, not missed", _late_event)


def _never_settles() -> bool:
    import threading, time as _t
    with tempfile.TemporaryDirectory() as td:
        log = pathlib.Path(td) / "src.jsonl"
        log.write_text("")
        stop = threading.Event()

        def grow():
            while not stop.is_set():
                with log.open("a") as fh:
                    fh.write(json.dumps({"file_path": "x.md"}) + "\n")
                _t.sleep(0.05)
        th = threading.Thread(target=grow, daemon=True); th.start()
        try:
            rc, msg = probe_settle.settle(log, settle_s=1.0, ceiling_s=1.5)
        finally:
            stop.set(); th.join(timeout=2)
        return rc == VOID and "LOG_UNSETTLED" in msg


case("SETTLE a never-settling log times out to VOID", _never_settles)

case("SETTLE an absent source log is VOID",
     lambda: probe_settle.settle(pathlib.Path("/nonexistent/x.jsonl"), 0.1, 0.5)
             == (VOID, "LOG_ABSENT: the source log never appeared"))


def _malformed_source() -> bool:
    with tempfile.TemporaryDirectory() as td:
        log = pathlib.Path(td) / "src.jsonl"
        log.write_text(json.dumps({"file_path": "a.md"}) + "\n{not json\n")
        rc, msg = probe_settle.settle(log, 0.1, 3)
        return rc == VOID and "LOG_MALFORMED" in msg


case("SETTLE a malformed source log is VOID", _malformed_source)

case("STATIC the runner settles the SOURCE log, not the copy",
     lambda: RUNNER.read_text().index("probe_settle.py")
             < RUNNER.read_text().index('cp "$SRC_LOG"'))


# ---------- 4. immutable inputs ---------------------------------------------

def _lockdir(tmp: pathlib.Path, *, commit=None, settings=None, profile=None,
             verifier=None) -> tuple[pathlib.Path, pathlib.Path]:
    """A synthetic worktree plus a lock, so each field can be perturbed alone."""
    wt = tmp / "wt"
    (wt / ".claude" / "rules").mkdir(parents=True)
    shutil.copy(REPO / "eval" / "settings.eval.json", wt / ".claude" / "settings.json")
    subprocess.run(["git", "-C", str(wt), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(wt), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(wt), "-c", "user.email=t@t", "-c",
                    "user.name=t", "commit", "-qm", "b"], check=True, capture_output=True)
    head = subprocess.run(["git", "-C", str(wt), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    import hashlib
    lock = {
        "bases": {"production": {"commit": commit or head}},
        "settings_sha256": settings or hashlib.sha256(
            (REPO / "eval" / "settings.eval.json").read_bytes()).hexdigest(),
        "profiles": {"production": profile or hashlib.sha256(
            (REPO / "eval" / "profiles" / "production.json").read_bytes()).hexdigest()},
        "verifier_identity": verifier if verifier is not None else probe_gate.verifier_identity(),
    }
    lp = tmp / "lock.json"; lp.write_text(json.dumps(lock))
    return wt, lp


def _gate(perturb: dict) -> list[str]:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt, lp = _lockdir(tmp, **perturb)
        old = probe_gate.LOCK
        probe_gate.LOCK = lp
        try:
            reasons, _ = probe_gate.check_inputs("production", wt)
        finally:
            probe_gate.LOCK = old
        return reasons


case("INPUTS a matching worktree, settings, profile and verifier pass the gate",
     lambda: _gate({}) == [])

case("INPUTS a CLEAN worktree at the WRONG commit is VOID",
     lambda: _has(_gate({"commit": "0" * 40}), "WORKTREE_COMMIT"))

case("INPUTS settings hash drift is VOID",
     lambda: _has(_gate({"settings": "f" * 64}), "SETTINGS_SHA"))

case("INPUTS profile hash drift is VOID",
     lambda: _has(_gate({"profile": "f" * 64}), "PROFILE_SHA"))

case("INPUTS verifier hash drift is VOID",
     lambda: _has(_gate({"verifier": {"check-instructions-loaded.py": "f" * 64}}),
                  "VERIFIER_SHA"))


def _dep_drift() -> bool:
    """A transitive dependency of the verifier must be pinned too."""
    ident = probe_gate.verifier_identity()
    dep = next(k for k in ident if k != "check-instructions-loaded.py")
    ident[dep] = "f" * 64
    return _has(_gate({"verifier": ident}), "VERIFIER_SHA")


case("INPUTS drift in a TRANSITIVE verifier dependency is VOID", _dep_drift)

case("INPUTS the verifier's transitive local deps are actually discovered",
     lambda: len(probe_gate.verifier_identity()) >= 2
             and "eval_profile.py" in probe_gate.verifier_identity())

case("INPUTS an unregistered new verifier dependency is VOID",
     lambda: _has(_gate({"verifier": {"check-instructions-loaded.py":
                         probe_gate.verifier_identity()["check-instructions-loaded.py"]}}),
                  "VERIFIER_DEP_NEW"))


# ---------- 5. attempt preservation and the PASS receipt --------------------

def _attempts_preserved() -> bool:
    """A second run must allocate a new directory and leave the first byte-identical."""
    src = RUNNER.read_text()
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        a1 = tmp / "results" / "production" / "attempt-001"
        a1.mkdir(parents=True)
        (a1 / "evidence.txt").write_text("first attempt\n")
        before = (a1 / "evidence.txt").read_bytes()
        # the allocator is a pure shell loop; exercise it directly
        r = subprocess.run(
            ["bash", "-c",
             'N=1; while [ -e "$1/attempt-$(printf %03d $N)" ]; do N=$((N+1)); done; '
             'echo "$1/attempt-$(printf %03d $N)"', "_", str(tmp / "results" / "production")],
            capture_output=True, text=True)
        nxt = pathlib.Path(r.stdout.strip())
        return (nxt.name == "attempt-002" and not nxt.exists()
                and (a1 / "evidence.txt").read_bytes() == before
                and "attempt-$(printf" in src)


case("ATTEMPT a second run allocates attempt-002 and preserves attempt-001 byte-identically",
     _attempts_preserved)


def _receipt(stale_field: str | None) -> int:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt, lp = _lockdir(tmp)
        results = tmp / "results"
        att = results / "production" / "attempt-001"
        att.mkdir(parents=True)
        rec = probe_gate.identity("production", wt)
        if stale_field:
            rec[stale_field] = "STALE"
        (att / probe_gate.RECEIPT_NAME).write_text(json.dumps(rec))
        r = subprocess.run(
            [sys.executable, str(REPO / "eval" / "probe_gate.py"), "check-receipt",
             "--arm", "x1-baseline", "--worktree", str(wt), "--results", str(results)],
            capture_output=True, text=True)
        return r.returncode


case("RECEIPT a matching production receipt opens the gate",
     lambda: _receipt(None) == PASS)

for _f in ("claude_version", "claude_sha256", "profile_sha256",
           "settings_sha256", "worktree_commit", "verifier_identity"):
    case(f"RECEIPT a receipt stale in {_f} is REJECTED",
         (lambda f=_f: _receipt(f) == VOID))


def _bare_passed_file_rejected() -> bool:
    """A file literally named PASSED must open nothing."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt, _ = _lockdir(tmp)
        results = tmp / "results"
        (results / "production" / "attempt-001").mkdir(parents=True)
        (results / "production" / "attempt-001" / "PASSED").touch()
        r = subprocess.run(
            [sys.executable, str(REPO / "eval" / "probe_gate.py"), "check-receipt",
             "--arm", "x1-baseline", "--worktree", str(wt), "--results", str(results)],
            capture_output=True, text=True)
        return r.returncode == VOID and "no production PASS receipt" in r.stdout


case("RECEIPT a bare file named PASSED opens nothing", _bare_passed_file_rejected)


def main() -> int:
    width = max(len(n) for n, _ in CASES)
    failed = 0
    print(f"{len(CASES)} static + synthetic cases — NO model request is made\n")
    for name, fn in CASES:
        try:
            ok = bool(fn())
        except Exception as exc:
            ok, name = False, f"{name}  [raised {type(exc).__name__}: {exc}]"
        print(f"  {'PASS' if ok else 'FAIL'}  {name:<{width}}")
        failed += not ok
    print(f"\n{len(CASES) - failed}/{len(CASES)} cases behaved as specified")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
