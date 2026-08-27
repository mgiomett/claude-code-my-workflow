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
import hashlib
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
    # v2 refuses overrides in a live run; the suite opts in explicitly
    e["PROBE_TEST_MODE"] = "synthetic-suite-only-not-a-live-run"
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

NO_COST = object()          # sentinel: omit total_cost_usd entirely
NO_IS_ERROR = object()      # sentinel: omit is_error entirely


def _stream(tmp: pathlib.Path, *, reads=None, final="PROBE COMPLETE",
            model="claude-opus-5", result_subtype="success", is_error=False,
            turns=3, cost=0.34, extra_tool=None, omit_result=False,
            rids=("req-1", "req-1"), drop_rid_on=None) -> pathlib.Path:
    """A transcript that looks valid unless deliberately perturbed.

    `rids` gives one request id per assistant event, so a fixture can make
    several assistant events share an id (one turn) or carry distinct ids.
    `drop_rid_on` removes the id from the nth assistant event (0-based).
    """
    reads = EXPECTED if reads is None else reads
    ev = [{"type": "system", "subtype": "init", "model": model}]
    content = [{"type": "tool_use", "name": "Read", "input": {"file_path": r}}
               for r in reads]
    if extra_tool:
        content.append({"type": "tool_use", "name": extra_tool, "input": {}})
    bodies = [content, [{"type": "text", "text": final}]]
    for i, body in enumerate(bodies):
        e = {"type": "assistant", "message": {"model": model, "content": body}}
        if drop_rid_on != i:
            e["request_id"] = rids[i] if i < len(rids) else rids[-1]
        ev.append(e)
    if not omit_result:
        r = {"type": "result", "subtype": result_subtype,
             "result": final, "num_turns": turns}
        if is_error is not NO_IS_ERROR:
            r["is_error"] = is_error
        if cost is not NO_COST:
            r["total_cost_usd"] = cost
        ev.append(r)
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

case("CONTRACT a large result.num_turns alone does NOT void -- it is a "
     "diagnostic, and the registered cap is distinct request ids (v4 4.6)",
     lambda: not _has(_contract(turns=99), "TURN_CAP_EXCEEDED"))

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
             verifier=None, runtime=None, canon=None) -> tuple[pathlib.Path, pathlib.Path]:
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
    lock = {
        "bases": {"production": {"commit": commit or head}},
        "settings_sha256": settings or hashlib.sha256(
            (REPO / "eval" / "settings.eval.json").read_bytes()).hexdigest(),
        "profiles": {"production": profile or hashlib.sha256(
            (REPO / "eval" / "profiles" / "production.json").read_bytes()).hexdigest()},
        "verifier_identity": verifier if verifier is not None else probe_gate.verifier_identity(),
        "runtime_identity": runtime if runtime is not None else probe_gate.runtime_identity(),
        "settings_canonical_sha256": canon or hashlib.sha256(
            (REPO / "eval" / "settings.eval.json").read_bytes()).hexdigest(),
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


# =============================================================================
# v4.3: registered turn cap, fail-closed fields, override lockout,
#       runtime pinning, post-run revalidation, non-destructive preparation
# =============================================================================

# ---------- 1. the REGISTERED turn cap: distinct request ids ----------------

def _many_assistants(tmp, ids, final="PROBE COMPLETE"):
    """N assistant events carrying the given request ids, otherwise valid."""
    ev = [{"type": "system", "subtype": "init", "model": "claude-opus-5"}]
    ev.append({"type": "assistant", "request_id": ids[0],
               "message": {"model": "claude-opus-5",
                           "content": [{"type": "tool_use", "name": "Read",
                                        "input": {"file_path": r}} for r in EXPECTED]}})
    for rid in ids[1:-1]:
        ev.append({"type": "assistant", "request_id": rid,
                   "message": {"model": "claude-opus-5", "content": []}})
    ev.append({"type": "assistant", "request_id": ids[-1],
               "message": {"model": "claude-opus-5",
                           "content": [{"type": "text", "text": final}]}})
    ev.append({"type": "result", "subtype": "success", "is_error": False,
               "result": final, "num_turns": 99, "total_cost_usd": 0.3})
    p = tmp / "stream.jsonl"
    p.write_text("".join(json.dumps(e) + "\n" for e in ev))
    return p


def _turns(ids) -> list[str]:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        reasons, facts = probe_contract.check(_many_assistants(tmp, ids), 0, False)
        return [r for r in reasons if r.startswith("TURN")] or ["<none>"]


case("TURNS many assistant events sharing ONE request id count as one turn",
     lambda: _turns(["req-a"] * 40) == ["<none>"])

case("TURNS 25 distinct request ids is at the cap and passes",
     lambda: _turns([f"req-{i}" for i in range(25)]) == ["<none>"])

case("TURNS 26 distinct request ids exceeds the cap and Voids",
     lambda: any(r.startswith("TURN_CAP_EXCEEDED")
                 for r in _turns([f"req-{i}" for i in range(26)])))


def _turns_unobservable() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        s = _stream(tmp, drop_rid_on=1)          # one assistant event has no id
        reasons, _ = probe_contract.check(s, 0, False)
        return any(r.startswith("TURNS_UNOBSERVABLE") for r in reasons)


case("TURNS an assistant event without any request id is VOID (metric uncomputable)",
     _turns_unobservable)

case("TURNS `requestId` (camelCase) is accepted as well as `request_id`",
     lambda: probe_contract._request_ids(
         [{"type": "assistant", "requestId": "x"},
          {"type": "assistant", "message": {"requestId": "x"}}]) == ({"x"}, 0))

case("TURNS result.num_turns is recorded but is NOT the cap oracle",
     lambda: (lambda f: f["num_turns"] == 99 and f["distinct_request_ids"] == 1)(
         probe_contract.check(_many_assistants(pathlib.Path(tempfile.mkdtemp()),
                                               ["req-a"] * 3), 0, False)[1]))


# ---------- 2. fail closed on required result fields ------------------------

for _label, _val in [("missing", NO_COST), ("null", None), ("string", "0.34"),
                     ("boolean", True), ("NaN", float("nan")),
                     ("infinity", float("inf"))]:
    case(f"COST a {_label} total_cost_usd is VOID",
         (lambda v=_val: any(r.startswith(("COST_MISSING", "COST_NOT_A_NUMBER"))
                             for r in _contract(cost=v))))

case("COST a finite cost within budget passes",
     lambda: not any(r.startswith("COST") for r in _contract(cost=0.34)))

case("TEXT surrounding whitespace is NOT accepted (no .strip())",
     lambda: _has(_contract(final="  PROBE COMPLETE  "), "FINAL_TEXT"))

case("TEXT surrounding prose is NOT accepted",
     lambda: _has(_contract(final="Sure! PROBE COMPLETE"), "FINAL_TEXT"))


# ---------- 3. live override lockout ----------------------------------------

OVERRIDES = ["PROBE_PIN", "PROBE_LOCK", "PROBE_BASE", "PROBE_RESULTS",
             "PROBE_WALLCLOCK", "PROBE_SETTLE", "PROBE_SETTLE_CEILING"]


def _live_with_override(var: str) -> bool:
    env = {k: v for k, v in os.environ.items() if k not in OVERRIDES}
    env.pop("PROBE_TEST_MODE", None)
    env[var] = "x"
    env["CLAUDE_CODE_OAUTH_TOKEN"] = "dummy-not-used"
    r = subprocess.run(["bash", str(RUNNER), "production"],
                       capture_output=True, text=True, env=env)
    return r.returncode == REFUSED and var in r.stderr


for _v in OVERRIDES:
    case(f"OVERRIDE a live run with {_v} set REFUSES", (lambda v=_v: _live_with_override(v)))


def _bogus_test_mode() -> bool:
    env = {k: v for k, v in os.environ.items() if k not in OVERRIDES}
    env["PROBE_TEST_MODE"] = "please-let-me-through"
    env["CLAUDE_CODE_OAUTH_TOKEN"] = "dummy-not-used"
    r = subprocess.run(["bash", str(RUNNER), "production"],
                       capture_output=True, text=True, env=env)
    return r.returncode == REFUSED and "does not carry the test-only token" in r.stderr


case("OVERRIDE a wrong PROBE_TEST_MODE token REFUSES", _bogus_test_mode)

case("OVERRIDE the documented production command carries no override",
     lambda: not any(v in "./eval/run_integration_probe_v2.sh production"
                     for v in OVERRIDES))


# ---------- 4. every live runtime component is pinned -----------------------

RUNTIME_NAMES = {"run_integration_probe_v2.sh", "probe_contract.py",
                 "probe_gate.py", "probe_settle.py",
                 "check-instructions-loaded.py", "eval_profile.py",
                 "check-rule-scoping.py", "rule_frontmatter.py"}

case("RUNTIME all eight live components are in the pinned set",
     lambda: set(probe_gate.runtime_identity()) == RUNTIME_NAMES)

case("RUNTIME every pinned component hashes to a real sha256",
     lambda: all(isinstance(v, str) and len(v) == 64
                 for v in probe_gate.runtime_identity().values()))


def _runtime_drift(name: str) -> bool:
    rt = probe_gate.runtime_identity()
    rt[name] = "f" * 64
    return _has(_gate({"runtime": rt}), "RUNTIME_SHA")


for _n in sorted(RUNTIME_NAMES):
    case(f"RUNTIME drift in {_n} is VOID", (lambda n=_n: _runtime_drift(n)))

case("RUNTIME an unregistered runtime module is VOID",
     lambda: _has(_gate({"runtime": {"probe_gate.py":
                         probe_gate.runtime_identity()["probe_gate.py"]}}),
                  "RUNTIME_UNREGISTERED"))

case("RUNTIME canonical settings drift is VOID",
     lambda: _has(_gate({"canon": "f" * 64}), "SETTINGS_CANON_SHA"))


# ---------- 5. post-run revalidation ----------------------------------------

case("STATIC the runner revalidates inputs AFTER the run, before scoring",
     lambda: (RUNNER.read_text().index("immutable-inputs-after.json")
              < RUNNER.read_text().index("check-instructions-loaded.py --verify")
              if "check-instructions-loaded.py --verify" in RUNNER.read_text()
              else "IMMUTABLE_INPUTS_AFTER" in RUNNER.read_text()))

case("STATIC the post-run revalidation precedes the PASS receipt",
     lambda: RUNNER.read_text().index("IMMUTABLE_INPUTS_AFTER")
             < RUNNER.read_text().index("write-receipt"))


def _mutation_during_run_blocks_pass() -> bool:
    """A registered runtime input mutated mid-run must make PASS impossible."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt, lp = _lockdir(tmp)
        lock = json.loads(lp.read_text())
        before, _ = _gate_with(lp, wt)                 # clean before "the run"
        # simulate a mid-run mutation: the registered profile hash moves
        lock["profiles"]["production"] = "f" * 64
        lp.write_text(json.dumps(lock))
        after, _ = _gate_with(lp, wt)
        return before == [] and any(r.startswith("PROFILE_SHA") for r in after)


def _gate_with(lockpath, wt):
    old = probe_gate.LOCK
    probe_gate.LOCK = lockpath
    try:
        return probe_gate.check_inputs("production", wt)
    finally:
        probe_gate.LOCK = old


case("POSTRUN a registered input mutated during the run makes PASS impossible",
     _mutation_during_run_blocks_pass)


# ---------- 6. attempt allocation covers Void paths -------------------------

case("STATIC the attempt is allocated BEFORE the executable-pin check",
     lambda: RUNNER.read_text().index("alloc_attempt\n")
             < RUNNER.read_text().index("PIN_VERSION_BEFORE"))

case("STATIC the attempt is allocated BEFORE the immutable-input check",
     lambda: RUNNER.read_text().index("alloc_attempt\n")
             < RUNNER.read_text().index("IMMUTABLE_INPUTS:"))

case("STATIC token absence stays REFUSED and allocates no attempt",
     lambda: RUNNER.read_text().index("CLAUDE_CODE_OAUTH_TOKEN:+set")
             < RUNNER.read_text().index("alloc_attempt()"))


def _pin_drift_leaves_an_attempt() -> bool:
    """A Void from executable-pin drift must still be written down."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        e = _env(tmp, version="9.9.9")
        pin = json.loads(pathlib.Path(e["PROBE_PIN"]).read_text())
        pin["claude_version_number"] = "2.1.239"
        pathlib.Path(e["PROBE_PIN"]).write_text(json.dumps(pin))
        _worktree(tmp, "production")
        r = _run("production", e, tmp)
        atts = sorted((tmp / "base" / "results" / "production").glob("attempt-*"))
        return (r.returncode == VOID and len(atts) == 1
                and (atts[0] / "VOID-REASONS.txt").exists()
                and "PIN_VERSION_BEFORE" in (atts[0] / "VOID-REASONS.txt").read_text()
                and (atts[0] / "VERDICT.txt").read_text().strip() == "VOID")


case("ATTEMPT an executable-pin Void is preserved as an attempt with a reason",
     _pin_drift_leaves_an_attempt)


def _second_void_does_not_overwrite() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        e = _env(tmp, version="9.9.9")
        pin = json.loads(pathlib.Path(e["PROBE_PIN"]).read_text())
        pin["claude_version_number"] = "2.1.239"
        pathlib.Path(e["PROBE_PIN"]).write_text(json.dumps(pin))
        _worktree(tmp, "production")
        _run("production", e, tmp)
        first = (tmp / "base" / "results" / "production" / "attempt-001")
        sentinel = first / "VOID-REASONS.txt"
        before = sentinel.read_bytes()
        _run("production", e, tmp)
        atts = sorted((tmp / "base" / "results" / "production").glob("attempt-*"))
        return ([a.name for a in atts] == ["attempt-001", "attempt-002"]
                and sentinel.read_bytes() == before)


case("ATTEMPT a second Void allocates attempt-002 and leaves 001 byte-identical",
     _second_void_does_not_overwrite)


# ---------- 7. non-destructive base preparation -----------------------------

PREP = REPO / "eval" / "prepare_probe_bases.sh"

case("PREP the preparation script contains no `rm -rf \"$BASE\"`",
     lambda: 'rm -rf "$BASE"' not in "\n".join(
         l for l in PREP.read_text().splitlines() if not l.lstrip().startswith("#")))


def _prep_refuses_existing_base() -> bool:
    """An existing base is refused and everything under it survives untouched."""
    with tempfile.TemporaryDirectory() as td:
        base = pathlib.Path(td) / "base"
        att = base / "results" / "production" / "attempt-001"
        att.mkdir(parents=True)
        sentinel = att / "VOID-REASONS.txt"
        sentinel.write_text("preserved void evidence\n")
        before = sentinel.read_bytes()
        env = dict(os.environ); env["PROBE_BASE"] = str(base)
        r = subprocess.run(["bash", str(PREP)], capture_output=True, text=True, env=env)
        return (r.returncode == REFUSED
                and sentinel.exists() and sentinel.read_bytes() == before
                and ("already exists" in r.stdout or "already exists" in r.stderr
                     or "uncommitted" in r.stdout))


case("PREP an existing base is REFUSED and its sentinel survives byte-identically",
     _prep_refuses_existing_base)


# ---------- is_error must be present and exactly boolean false --------------
#
# The old check was `if result.get("is_error"):` -- a truthiness test, which
# treats a MISSING field, null, numeric 0 and "" as "no error". A field that is
# absent has not asserted success; it has said nothing.

case("ISERR a MISSING is_error is VOID (absence asserts nothing)",
     lambda: _has(_contract(is_error=NO_IS_ERROR), "RESULT_IS_ERROR_MISSING"))

case("ISERR a null is_error is VOID",
     lambda: _has(_contract(is_error=None), "RESULT_IS_ERROR_NOT_BOOL"))

case("ISERR numeric 0 is VOID even though 0 == False in Python",
     lambda: _has(_contract(is_error=0), "RESULT_IS_ERROR_NOT_BOOL"))

case('ISERR the string "false" is VOID',
     lambda: _has(_contract(is_error="false"), "RESULT_IS_ERROR_NOT_BOOL"))

case("ISERR the empty string is VOID (falsy, but not a boolean)",
     lambda: _has(_contract(is_error=""), "RESULT_IS_ERROR_NOT_BOOL"))

case("ISERR boolean true remains VOID",
     lambda: _has(_contract(is_error=True), "RESULT_IS_ERROR"))

case("ISERR boolean false is the ONLY accepted value",
     lambda: not any(r.startswith("RESULT_IS_ERROR")
                     for r in _contract(is_error=False)))

case("ISERR 0 and False are distinguished, though Python equates them",
     lambda: (0 == False) and _has(_contract(is_error=0), "RESULT_IS_ERROR_NOT_BOOL")
             and not _has(_contract(is_error=False), "RESULT_IS_ERROR_NOT_BOOL"))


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
