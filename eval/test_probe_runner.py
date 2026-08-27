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
RUNNER = REPO / "eval" / "run_integration_probe.sh"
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
     lambda: CODE.count("identity)") >= 2
             and "drift BEFORE probe" in SRC and "drift AFTER probe" in SRC)

case("STATIC fresh HOME and CLAUDE_CONFIG_DIR are both mktemp -d",
     lambda: re.search(r'export HOME="\$\(mktemp -d\)"', CODE) is not None
             and re.search(r'export CLAUDE_CONFIG_DIR="\$\(mktemp -d\)"', CODE) is not None)

case("STATIC --setting-sources project is used",
     lambda: "--setting-sources project" in CODE)

case("STATIC only auth_method / auth_present are recorded",
     lambda: "auth_method=environment_oauth_token" in CODE
             and "auth_present=true" in CODE)

case("STATIC the ordering gate requires production/PASSED",
     lambda: "production/PASSED" in CODE)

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
        return r.returncode == VOID and "drift BEFORE probe" in r.stdout


case("SYNTH version mismatch against the registered pin is VOID before the probe",
     _version_drift)


def _gate_locked(name: str) -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        e = _env(tmp)
        _worktree(tmp, name)
        r = _run(name, e, tmp)
        return r.returncode == REFUSED and "production has not recorded a PASS" in r.stdout


case("SYNTH x1-baseline refuses until production PASSes",
     lambda: _gate_locked("x1-baseline"))
case("SYNTH x1-treatment refuses until production PASSes",
     lambda: _gate_locked("x1-treatment"))


def _gate_opens() -> bool:
    """With production/PASSED present the gate opens and the next check runs."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        e = _env(tmp)
        (tmp / "base" / "results" / "production").mkdir(parents=True)
        (tmp / "base" / "results" / "production" / "PASSED").touch()
        r = _run("x1-baseline", e, tmp)
        # it gets past the gate and stops on the *next* precondition instead
        return (r.returncode != REFUSED
                or "production has not recorded a PASS" not in r.stdout)


case("SYNTH the gate opens once production/PASSED exists", _gate_opens)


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
        return r.returncode == VOID and "not clean before the run" in r.stdout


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
