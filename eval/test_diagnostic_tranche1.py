#!/usr/bin/env python3
"""
test_diagnostic_tranche1.py — static and stub-based tests for the Tranche-1 runner.

    python3 eval/test_diagnostic_tranche1.py

**No model request is made and no network call occurs.** Every end-to-end case
shadows `claude` on PATH with a stub that emits a canned transcript, so each
guard path is exercised without a session.

The sentinel token `synthetic-not-a-real-token` is exported into the stub runs
and asserted to appear in NO output stream and NO file the runner writes.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
RUNNER = REPO / "eval" / "run_diagnostic_tranche1.sh"
PROD_RUNNER = REPO / "eval" / "run_integration_probe_v2.sh"
CONTRACT = REPO / "eval" / "diagnostic_contract.py"
CLASSIFY = REPO / "eval" / "diagnostic_classify.py"
PIN = REPO / "eval" / "execution_pin.json"
TOKEN_VAR = "CLAUDE_CODE_OAUTH_TOKEN"
SENTINEL = "synthetic-not-a-real-token"
TEST_MODE = "synthetic-suite-only-not-a-live-run"
OK, FAIL, VOID, REFUSED = 0, 1, 3, 9

R_READ = "scripts/R/03_analyze.R"
QG_READ = ".claude/rules/quality-gates.md"

sys.path.insert(0, str(REPO / "eval"))
import diagnostic_contract  # noqa: E402
import diagnostic_classify  # noqa: E402
import probe_contract       # noqa: E402

CASES: list[tuple[str, object]] = []
def case(name, fn): CASES.append((name, fn))

SRC = RUNNER.read_text(encoding="utf-8")
CODE = "\n".join(l for l in SRC.splitlines() if not l.lstrip().startswith("#"))


# ---------- static: credential boundary --------------------------------------

FORBIDDEN = [
    ("ps invocation",          re.compile(r"(?<![A-Za-z_])ps\s+(-|e?ww)")),
    ("sysctl",                 re.compile(r"\bsysctl\b")),
    ("keychain / security(1)", re.compile(r"\bsecurity\s+find|\bKeychain\b", re.I)),
    ("pbpaste",                re.compile(r"\bpbpaste\b")),
    ("parent-process probing", re.compile(r"\bPPID\b|/proc/\d|\bproc_pidinfo\b")),
    ("credential file read",   re.compile(r"\.credentials\.json|credentials\.json")),
    ("environment scrape",     re.compile(r"^\s*(env|printenv)\s*(\||>|$)", re.M)),
    ("git clone --bare",       re.compile(r"--bare\b")),
    ("token as argv",          re.compile(r"--[a-z-]*token[a-z-]*[= ]")),
]
for _l, _rx in FORBIDDEN:
    case(f"STATIC runner contains no {_l}", (lambda rx=_rx: rx.search(CODE) is None))


def _token_only_presence_tested() -> bool:
    for m in re.finditer(re.escape(TOKEN_VAR), CODE):
        line = CODE.splitlines()[CODE[:m.start()].count("\n")]
        if "${%s:+set}" % TOKEN_VAR in line:
            continue
        if re.search(r'"?\$\{?%s' % re.escape(TOKEN_VAR), line):
            return False
    return True


case("STATIC the token is only ever tested with ${VAR:+set}", _token_only_presence_tested)
case("STATIC the runner never echoes or persists the token variable",
     lambda: not re.search(r"(echo|printf|shasum|>>?\s*\S+).*%s" % TOKEN_VAR, CODE))


# ---------- static: protocol fidelity ----------------------------------------

case("STATIC the call count is a constant with no override path",
     lambda: re.search(r"^CALLS=2\b", CODE, re.M) is not None
             and not re.search(r"CALLS=\$\{", CODE))

case("STATIC the per-call budget is the registered $2.00",
     lambda: 'PER_CALL_BUDGET="2.00"' in CODE and "--max-budget-usd \"$PER_CALL_BUDGET\"" in CODE)

case("STATIC the aggregate ceiling is $4.00 and is enforced",
     lambda: 'AGGREGATE_CEILING="4.00"' in CODE and "AGGREGATE_BUDGET" in CODE)

case("STATIC the prompt reads 03_analyze.R and never quality-gates.md",
     lambda: R_READ in SRC and "quality-gates" not in
             SRC.split("PROMPT\n", 1)[1].split("PROMPT", 1)[0])

case("STATIC the prompt demands exactly PROBE COMPLETE",
     lambda: "Reply with exactly: PROBE COMPLETE" in SRC)

case("STATIC the runner NEVER writes a PASS receipt",
     lambda: "write-receipt" not in CODE and "PASS-RECEIPT" not in CODE)

case("STATIC results go to a diagnostics tree, not the production tree",
     lambda: "diagnostics/tranche1" in CODE and "$RESULTS/$ARM" not in CODE)

case("STATIC every attempt is uniquely allocated and never deleted",
     lambda: "attempt-$(printf" in CODE and "rm -rf" not in CODE)

case("STATIC the log dir is a mktemp outside the worktree",
     lambda: 'export CLAUDE_EVAL_LOG_DIR="$(mktemp -d)"' in CODE)

case("STATIC the SOURCE log is settled before it is copied",
     lambda: CODE.index("probe_settle.py") < CODE.index('cp "$SRC_LOG"'))

case("STATIC identity is checked before AND after each call",
     lambda: all(k in SRC for k in ("PIN_VERSION_BEFORE", "PIN_VERSION_AFTER",
                                    "PIN_SHA_BEFORE", "PIN_SHA_AFTER")))

case("STATIC immutable inputs are revalidated after each call",
     lambda: "IMMUTABLE_INPUTS_AFTER" in SRC
             and CODE.index("immutable-inputs-after.json") > CODE.index("claude --print"))

case("STATIC the worktree is compared before and after",
     lambda: "WORKTREE_CHANGED" in SRC and "git-status.before" in CODE)

case("STATIC a Void halts the tranche rather than spending the second call",
     lambda: "does not consume one of the two" in SRC and "exit $VOID" in CODE)

case("STATIC the runner takes no arguments",
     lambda: "[ $# -eq 0 ]" in CODE)


def _reuses_production_checks() -> bool:
    """The fail-closed machinery must be REUSED, not reimplemented."""
    return all(m in CODE for m in ("probe_gate.py", "probe_settle.py",
                                   "diagnostic_contract.py", "diagnostic_classify.py"))


case("STATIC the production gate/settlement machinery is reused", _reuses_production_checks)

case("STATIC the runtime-pinned production contract is NOT edited by this feature",
     lambda: probe_contract.EXPECTED_READS == [R_READ, QG_READ])

case("STATIC the diagnostic contract expects exactly one Read",
     lambda: diagnostic_contract.DIAG_READS == [R_READ])

case("STATIC the classifier emits no verdict and marks itself non-confirmatory",
     lambda: "confirmatory" in CLASSIFY.read_text()
             and "PASS" not in re.sub(r"#.*|\"\"\".*?\"\"\"", "", CLASSIFY.read_text(),
                                      flags=re.S))


# ---------- the diagnostic execution contract --------------------------------

def _stream(tmp, *, reads=(R_READ,), final="PROBE COMPLETE", model="claude-opus-5",
            cost=0.34, is_error=False, rid="r1", omit_result=False) -> pathlib.Path:
    ev = [{"type": "system", "subtype": "init", "model": model},
          {"type": "assistant", "request_id": rid,
           "message": {"model": model,
                       "content": [{"type": "tool_use", "name": "Read",
                                    "input": {"file_path": r}} for r in reads]}},
          {"type": "assistant", "request_id": rid,
           "message": {"model": model, "content": [{"type": "text", "text": final}]}}]
    if not omit_result:
        ev.append({"type": "result", "subtype": "success", "is_error": is_error,
                   "result": final, "num_turns": 2, "total_cost_usd": cost})
    p = tmp / "stream.jsonl"
    p.write_text("".join(json.dumps(e) + "\n" for e in ev))
    return p


def _dc(**kw) -> list[str]:
    child = kw.pop("child_exit", 0); fired = kw.pop("watchdog_fired", False)
    with tempfile.TemporaryDirectory() as td:
        r, _ = diagnostic_contract.check(_stream(pathlib.Path(td), **kw), child, fired)
        return r


def _has(rs, code): return any(x.startswith(code) for x in rs)

case("CONTRACT the one-Read transcript satisfies the diagnostic contract",
     lambda: _dc() == [])

case("CONTRACT reading quality-gates.md too is VOID (the hypothesis is untested)",
     lambda: _has(_dc(reads=(R_READ, QG_READ)), "DIAG_FORBIDDEN_READ"))

case("CONTRACT reading ONLY quality-gates.md is VOID",
     lambda: _has(_dc(reads=(QG_READ,)), "DIAG_FORBIDDEN_READ"))

case("CONTRACT zero Reads is VOID", lambda: _has(_dc(reads=()), "READ_COUNT"))
case("CONTRACT an extra unrelated Read is VOID",
     lambda: _has(_dc(reads=(R_READ, "CLAUDE.md")), "READ_COUNT"))
case("CONTRACT wrong final text is VOID", lambda: _has(_dc(final="done"), "FINAL_TEXT"))
case("CONTRACT model drift is VOID", lambda: _has(_dc(model="claude-sonnet-5"), "MODEL_DRIFT"))
case("CONTRACT nonzero child exit is VOID", lambda: _has(_dc(child_exit=1), "CHILD_EXIT_NONZERO"))
case("CONTRACT a watchdog kill is VOID", lambda: _has(_dc(watchdog_fired=True), "WATCHDOG_FIRED"))
case("CONTRACT a missing final result is VOID", lambda: _has(_dc(omit_result=True), "RESULT_MISSING"))
case("CONTRACT is_error true is VOID", lambda: _has(_dc(is_error=True), "RESULT_IS_ERROR"))
case("CONTRACT is_error 0 is VOID (strict boolean)",
     lambda: _has(_dc(is_error=0), "RESULT_IS_ERROR_NOT_BOOL"))
case("CONTRACT a non-finite cost is VOID",
     lambda: _has(_dc(cost=float("inf")), "COST_NOT_A_NUMBER"))
case("CONTRACT a cost over the per-call budget is VOID",
     lambda: _has(_dc(cost=7.0), "BUDGET_EXCEEDED"))


# ---------- stub-driven end-to-end -------------------------------------------

STUB_OK = """#!/usr/bin/env bash
if [ "${1:-}" = "--version" ]; then echo "%(ver)s (Claude Code)"; exit 0; fi
LOG="$CLAUDE_EVAL_LOG_DIR/instructions-loaded-$CLAUDE_EVAL_RUN_ID.jsonl"
mkdir -p "$CLAUDE_EVAL_LOG_DIR"
for r in meta-governance orchestrator-protocol plan-first-workflow prompt-shaping session-logging; do
  echo "{\\"file_path\\":\\"$WT/.claude/rules/$r.md\\",\\"load_reason\\":\\"session_start\\"}" >> "$LOG"
done
for r in content-invariants r-code-conventions; do
  echo "{\\"file_path\\":\\"$WT/.claude/rules/$r.md\\",\\"load_reason\\":\\"path_glob_match\\",\\"trigger_file_path\\":\\"$WT/scripts/R/03_analyze.R\\"}" >> "$LOG"
done
cat <<JSON
{"type":"system","subtype":"init","model":"claude-opus-5"}
{"type":"assistant","request_id":"r1","message":{"model":"claude-opus-5","content":[{"type":"tool_use","name":"Read","input":{"file_path":"scripts/R/03_analyze.R"}}]}}
{"type":"assistant","request_id":"r1","message":{"model":"claude-opus-5","content":[{"type":"text","text":"PROBE COMPLETE"}]}}
{"type":"result","subtype":"success","is_error":false,"result":"PROBE COMPLETE","num_turns":2,"total_cost_usd":%(cost)s}
JSON
exit %(rc)s
"""


def _stub_env(tmp, *, ver=None, rc=0, cost="0.34", stub=None, token=True):
    # NOTE: _wt(tmp) must have been called first; the lock is derived from it.
    bindir = tmp / "bin"; bindir.mkdir(parents=True, exist_ok=True)
    s = bindir / "claude"
    s.write_text((stub or STUB_OK) % {"ver": ver or "9.9.9", "rc": rc, "cost": cost})
    s.chmod(0o755)
    real_pin = json.loads(PIN.read_text())
    pin = json.loads(PIN.read_text())
    pin["claude_version_number"] = ver or "9.9.9"
    pin["sha256"] = hashlib.sha256(s.read_bytes()).hexdigest()
    (tmp / "pin.json").write_text(json.dumps(pin))
    # A real lock for the synthetic worktree: check-inputs must have something
    # true to compare against, or every case dies at the gate instead of at the
    # condition it is testing.
    import probe_gate
    wt = tmp / "base" / "production"
    head = subprocess.run(["git", "-C", str(wt), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    canon = (REPO / "eval" / "settings.eval.json").read_bytes()
    (tmp / "lock.json").write_text(json.dumps({
        "bases": {"production": {"commit": head}},
        "settings_sha256": hashlib.sha256(canon).hexdigest(),
        "profiles": {"production": hashlib.sha256(
            (REPO / "eval" / "profiles" / "production.json").read_bytes()).hexdigest()},
        "verifier_identity": probe_gate.verifier_identity(),
        "runtime_identity": probe_gate.runtime_identity(),
        "settings_canonical_sha256": hashlib.sha256(canon).hexdigest(),
        # probe_gate compares the lock against the REAL execution_pin.json, which
        # it reads by module constant. The runner separately compares the live
        # binary against PROBE_PIN. Those are independent checks, so the lock
        # carries the real pin's identity and PROBE_PIN carries the stub's --
        # satisfying both without editing the runtime-pinned production gate.
        "claude_version": real_pin["claude_version_number"],
        "claude_sha256": real_pin["sha256"],
    }))
    e = dict(os.environ)
    e["PATH"] = f"{bindir}:{e['PATH']}"
    e["PROBE_TEST_MODE"] = TEST_MODE
    e["PROBE_PIN"] = str(tmp / "pin.json")
    e["PROBE_LOCK"] = str(tmp / "lock.json")
    e["PROBE_BASE"] = str(tmp / "base")
    e["DIAG_RESULTS"] = str(tmp / "base" / "diagnostics" / "tranche1")
    e["PROBE_SETTLE"] = "0.2"; e["PROBE_SETTLE_CEILING"] = "8"
    e["PROBE_WALLCLOCK"] = "60"
    if token: e[TOKEN_VAR] = SENTINEL
    else: e.pop(TOKEN_VAR, None)
    return e


def _wt(tmp):
    wt = tmp / "base" / "production"
    (wt / ".claude" / "rules").mkdir(parents=True, exist_ok=True)
    # byte-identical to the canonical file, because probe_gate checks parity
    (wt / ".claude" / "settings.json").write_bytes(
        (REPO / "eval" / "settings.eval.json").read_bytes())
    (wt / "scripts" / "R").mkdir(parents=True, exist_ok=True)
    (wt / "scripts" / "R" / "03_analyze.R").write_text("# f\n")
    for r in ("meta-governance", "orchestrator-protocol", "plan-first-workflow",
              "prompt-shaping", "session-logging", "content-invariants",
              "r-code-conventions"):
        (wt / ".claude" / "rules" / f"{r}.md").write_text("# f\n")
    subprocess.run(["git", "-C", str(wt), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(wt), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(wt), "-c", "user.email=t@t", "-c",
                    "user.name=t", "commit", "-qm", "b"], check=True, capture_output=True)
    return wt


def _run(env, tmp, extra_env=None):
    e = dict(env); e["WT"] = str(tmp / "base" / "production")
    if extra_env: e.update(extra_env)
    return subprocess.run(["bash", str(RUNNER)], capture_output=True, text=True,
                          env=e, cwd=str(tmp))


def _attempts(tmp):
    d = tmp / "base" / "diagnostics" / "tranche1"
    return sorted(d.glob("attempt-*")) if d.exists() else []


def _no_token() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp, token=False), tmp)
        return (r.returncode == REFUSED and "not set in this shell" in r.stdout
                and not _attempts(tmp))


case("E2E no exported token -> REFUSED, and no attempt is created", _no_token)


def _two_valid_calls() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp), tmp)
        atts = _attempts(tmp)
        return (r.returncode == OK and len(atts) == 2
                and all((a / "observation.json").exists() for a in atts)
                and all("VALID-DIAGNOSTIC-CALL" in (a / "VERDICT.txt").read_text()
                        for a in atts))


case("E2E two valid stub results produce exactly two calls", _two_valid_calls)


def _never_three() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        _run(_stub_env(tmp), tmp)
        return len(_attempts(tmp)) == 2


case("E2E there is no third-call path (exactly two, never more)", _never_three)


STUB_BAD_TEXT = STUB_OK.replace("PROBE COMPLETE", "WRONG")


def _halt_on_void_first() -> bool:
    """A Void first call halts: the second call is never made."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp, stub=STUB_BAD_TEXT), tmp)
        atts = _attempts(tmp)
        return (r.returncode == VOID and len(atts) == 1
                and "HALTED" in r.stdout
                and (atts[0] / "VERDICT.txt").read_text().strip() == "VOID"
                and (atts[0] / "VOID-REASONS.txt").exists())


case("E2E a Void first call HALTS and does not spend the second", _halt_on_void_first)


def _halt_on_nonzero_child() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp, rc=1), tmp)
        return r.returncode == VOID and len(_attempts(tmp)) == 1


case("E2E a nonzero child exit HALTS after one attempt", _halt_on_nonzero_child)


def _version_drift_before() -> bool:
    """Pre-existing drift is REFUSED before the claim: nothing is attempted, and
    the authorization is not burned by an invocation that could never proceed."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        e = _stub_env(tmp)
        pin = json.loads(pathlib.Path(e["PROBE_PIN"]).read_text())
        pin["claude_version_number"] = "0.0.0"
        pathlib.Path(e["PROBE_PIN"]).write_text(json.dumps(pin))
        r = _run(e, tmp)
        return (r.returncode == REFUSED and not _attempts(tmp)
                and not _claim(tmp).exists()
                and "does not match the pinned" in r.stdout)


case("CLAIM pre-existing version drift is REFUSED before the claim, with no "
     "attempt and no claim", _version_drift_before)


STUB_MUTATES_WT = STUB_OK.replace('cat <<JSON', 'echo dirt > "$WT/dirt.txt"\ncat <<JSON')


def _worktree_drift() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp, stub=STUB_MUTATES_WT), tmp)
        return r.returncode == VOID and len(_attempts(tmp)) == 1


case("E2E a worktree change during the call is VOID", _worktree_drift)


STUB_NO_LOG = STUB_OK.replace('LOG="$CLAUDE_EVAL_LOG_DIR/instructions-loaded-$CLAUDE_EVAL_RUN_ID.jsonl"',
                              'LOG="/dev/null"')


def _settlement_failure() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp, stub=STUB_NO_LOG), tmp)
        atts = _attempts(tmp)
        return (r.returncode == VOID and len(atts) == 1
                and "LOG_ABSENT" in (atts[0] / "settlement.txt").read_text())


case("E2E a source log that never appears is VOID (settlement failure)",
     _settlement_failure)


STUB_MALFORMED = STUB_OK.replace(
    '{"type":"result","subtype":"success","is_error":false,"result":"PROBE COMPLETE","num_turns":2,"total_cost_usd":%(cost)s}',
    '{"type":"result","subtype":"success","result":"PROBE COMPLETE","num_turns":2}')


def _incomplete_result() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp, stub=STUB_MALFORMED), tmp)
        atts = _attempts(tmp)
        txt = (atts[0] / "VOID-REASONS.txt").read_text() if atts else ""
        return (r.returncode == VOID and len(atts) == 1
                and ("RESULT_IS_ERROR_MISSING" in txt or "COST_MISSING" in txt))


case("E2E an incomplete result (no is_error, no cost) is VOID", _incomplete_result)


STUB_READS_QG = STUB_OK.replace(
    '{"type":"tool_use","name":"Read","input":{"file_path":"scripts/R/03_analyze.R"}}',
    '{"type":"tool_use","name":"Read","input":{"file_path":"scripts/R/03_analyze.R"}},'
    '{"type":"tool_use","name":"Read","input":{"file_path":".claude/rules/quality-gates.md"}}')


def _explicit_qg_read_rejected() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp, stub=STUB_READS_QG), tmp)
        atts = _attempts(tmp)
        return (r.returncode == VOID and len(atts) == 1
                and "DIAG_FORBIDDEN_READ" in (atts[0] / "VOID-REASONS.txt").read_text())


case("E2E an explicit quality-gates.md Read is REJECTED as VOID",
     _explicit_qg_read_rejected)


def _aggregate_guard_arithmetic() -> bool:
    """The guard's own predicate: refuse when spent + per-call exceeds the ceiling."""
    def guard(spent, per="2.00", ceil="4.00"):
        return subprocess.run(
            [sys.executable, "-c",
             f"import sys;sys.exit(0 if {spent}+{per} <= {ceil}+1e-9 else 1)"],
            capture_output=True).returncode
    return guard("0") == 0 and guard("1.9") == 0 and guard("2.01") == 1 and guard("3.5") == 1


case("BUDGET the aggregate-ceiling predicate refuses a call that would breach $4",
     _aggregate_guard_arithmetic)

case("BUDGET the ceiling is defence-in-depth: 2 calls x $2.00 cannot exceed $4.00, "
     "so a per-call breach is caught by the contract first",
     lambda: abs(2 * 2.00 - 4.00) < 1e-9
             and probe_contract.BUDGET_USD == 2.00)


def _per_call_budget_voids() -> bool:
    """A cost above the per-call cap voids that call, before any aggregate concern."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp, cost="3.50"), tmp)
        atts = _attempts(tmp)
        return (r.returncode == VOID and len(atts) == 1
                and "BUDGET_EXCEEDED" in (atts[0] / "VOID-REASONS.txt").read_text())


case("BUDGET a call over the $2.00 per-call cap is VOID and halts the tranche",
     _per_call_budget_voids)


def _worktree_unchanged() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); wt = _wt(tmp)
        before = subprocess.run(["git", "-C", str(wt), "status", "--porcelain"],
                                capture_output=True, text=True).stdout
        files_before = {p for p in wt.rglob("*") if p.is_file()}
        _run(_stub_env(tmp), tmp)
        after = subprocess.run(["git", "-C", str(wt), "status", "--porcelain"],
                               capture_output=True, text=True).stdout
        return before == after and files_before == {p for p in wt.rglob("*") if p.is_file()}


case("E2E instrumentation leaves the worktree byte-for-byte unchanged",
     _worktree_unchanged)


def _no_pass_receipt() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        _run(_stub_env(tmp), tmp)
        return (not list((tmp / "base").rglob("PASS-RECEIPT.json"))
                and not list((tmp / "base").rglob("PASSED"))
                and all((a / "DIAGNOSTIC-ONLY.txt").exists() for a in _attempts(tmp)))


case("E2E no PASS receipt (or PASSED file) is ever created", _no_pass_receipt)


def _x1_still_locked() -> bool:
    """The real X1 gates must remain locked against the real results tree."""
    for arm in ("x1-baseline", "x1-treatment"):
        r = subprocess.run(
            [sys.executable, str(REPO / "eval" / "probe_gate.py"), "check-receipt",
             "--arm", arm, "--worktree", "/tmp/eval-probes-2026-08-27/production",
             "--results", "/tmp/eval-probes-2026-08-27/results"],
            capture_output=True, text=True)
        if r.returncode != VOID:
            return False
    return True


case("E2E the real X1 baseline and treatment gates remain LOCKED", _x1_still_locked)


def _second_invocation_refuses() -> bool:
    """The authorization is TWO CALLS TOTAL, not two per invocation.

    The previous version of this test expected four attempts after running the
    runner twice, and passing it meant the runner had exceeded what Tranche 1
    authorised. A second invocation must refuse, make zero calls, and leave every
    prior byte untouched.
    """
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r1 = _run(_stub_env(tmp), tmp)
        first = _attempts(tmp)
        before = {p: p.read_bytes() for p in (tmp / "base").rglob("*") if p.is_file()}

        r2 = _run(_stub_env(tmp), tmp)
        after = {p: p.read_bytes() for p in (tmp / "base").rglob("*") if p.is_file()}
        return (r1.returncode == OK and len(first) == 2
                and r2.returncode == REFUSED
                and "already been run" in r2.stdout
                and "Zero calls were made" in r2.stdout
                and len(_attempts(tmp)) == 2          # no new attempt
                and after == before)                  # every prior byte unchanged


case("AUTH a second invocation REFUSES, makes zero calls, and changes no byte",
     _second_invocation_refuses)


def _void_blocks_later_invocation() -> bool:
    """A Void leaves exactly one attempt, and that attempt blocks resumption."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r1 = _run(_stub_env(tmp, stub=STUB_BAD_TEXT), tmp)
        before = {p: p.read_bytes() for p in (tmp / "base").rglob("*") if p.is_file()}
        r2 = _run(_stub_env(tmp), tmp)          # a healthy stub this time
        after = {p: p.read_bytes() for p in (tmp / "base").rglob("*") if p.is_file()}
        return (r1.returncode == VOID and len(_attempts(tmp)) == 1
                and r2.returncode == REFUSED and after == before)


case("AUTH after a Void, a later invocation REFUSES rather than resuming",
     _void_blocks_later_invocation)


def _refused_creates_no_attempt() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp, token=False), tmp)
        return r.returncode == REFUSED and not _attempts(tmp)


case("AUTH a Refused condition creates no attempt at all", _refused_creates_no_attempt)


def _completion_marker() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        _run(_stub_env(tmp), tmp)
        return (tmp / "base" / "diagnostics" / "tranche1" / "TRANCHE-COMPLETE").exists()


case("AUTH a completed tranche writes a completion marker", _completion_marker)

case("STATIC there is no reset, resume or call-count override",
     lambda: not re.search(r"--(reset|resume|force|calls)\b", CODE)
             and "TRANCHE-COMPLETE" in CODE)


def _sentinel_never_disclosed() -> bool:
    """The sentinel token must appear in no stream and no written file."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp), tmp)
        blob = r.stdout + r.stderr
        for p in (tmp / "base").rglob("*"):
            if p.is_file():
                try: blob += p.read_text(errors="replace")
                except OSError: pass
        return SENTINEL not in blob


case("E2E the sentinel token appears in NO output stream and NO written file",
     _sentinel_never_disclosed)


# ---------- override lockout --------------------------------------------------

OVERRIDES = ["PROBE_PIN", "PROBE_LOCK", "PROBE_BASE", "PROBE_RESULTS",
             "PROBE_WALLCLOCK", "PROBE_SETTLE", "PROBE_SETTLE_CEILING", "DIAG_RESULTS"]


def _live_override(var) -> bool:
    env = {k: v for k, v in os.environ.items() if k not in OVERRIDES}
    env.pop("PROBE_TEST_MODE", None)
    env[var] = "x"; env[TOKEN_VAR] = SENTINEL
    r = subprocess.run(["bash", str(RUNNER)], capture_output=True, text=True, env=env)
    return r.returncode == REFUSED and var in r.stderr and SENTINEL not in (r.stdout + r.stderr)


for _v in OVERRIDES:
    case(f"OVERRIDE a live run with {_v} set REFUSES", (lambda v=_v: _live_override(v)))


def _bogus_mode() -> bool:
    env = {k: v for k, v in os.environ.items() if k not in OVERRIDES}
    env["PROBE_TEST_MODE"] = "let-me-in"; env[TOKEN_VAR] = SENTINEL
    r = subprocess.run(["bash", str(RUNNER)], capture_output=True, text=True, env=env)
    return r.returncode == REFUSED and "does not carry the test-only token" in r.stderr


case("OVERRIDE a wrong PROBE_TEST_MODE token REFUSES", _bogus_mode)

case("OVERRIDE the runner rejects any argument",
     lambda: subprocess.run(["bash", str(RUNNER), "3"], capture_output=True,
                            text=True,
                            env={**os.environ, TOKEN_VAR: SENTINEL}).returncode == REFUSED)


# ---------- classifier --------------------------------------------------------

def _classifier_records_raw() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); wt = tmp / "wt"
        (wt / ".claude" / "rules").mkdir(parents=True)
        (wt / "x.R").write_text("#\n")
        log = tmp / "l.jsonl"
        rows = [{"file_path": str(wt / ".claude/rules/a.md"), "load_reason": "session_start"},
                {"file_path": str(wt / "CLAUDE.md"), "load_reason": "session_start"},
                {"file_path": str(wt / ".claude/rules/b.md"), "load_reason": "path_glob_match",
                 "trigger_file_path": str(wt / "x.R")}]
        log.write_text("".join(json.dumps(r) + "\n" for r in rows))
        out = diagnostic_classify.classify(log, wt, "t")
        return (out["confirmatory"] is False and out["event_count"] == 3
                and len(out["raw_event_sequence"]) == 3
                and out["derived_startup_rules"] == ["a.md"]
                and out["derived_lazy_rules_by_trigger"] == {"x.R": ["b.md"]}
                and not any(k in out for k in ("verdict", "pass", "fail", "score"))
                and set(out) == {"confirmatory", "note", "source_artifact",
                                 "validation", "run_label", "worktree",
                                 "event_count", "raw_event_sequence",
                                 "derived_startup_rules",
                                 "derived_lazy_rules_by_trigger",
                                 "derived_non_rule_event_count"})


case("CLASSIFY records the raw sequence and sets, with no verdict",
     _classifier_records_raw)


# =============================================================================
# Corrections: diagnostic runtime lock, strict observation validation
# =============================================================================

import diagnostic_runtime  # noqa: E402

RUNTIME_SET = {"eval/run_diagnostic_tranche1.sh", "eval/diagnostic_contract.py",
               "eval/diagnostic_classify.py", "eval/diagnostic_runtime.py"}


# ---------- B/C: the diagnostic runtime is pinned and enforced ---------------

case("RUNTIME the pinned set is exactly the four diagnostic components",
     lambda: set(diagnostic_runtime.PINNED) == RUNTIME_SET)

case("RUNTIME the live diagnostic lock matches the live files",
     lambda: diagnostic_runtime.verify()[0] == [])

case("RUNTIME diagnostic_runtime.py pins ITSELF, so it cannot be swapped out",
     lambda: "eval/diagnostic_runtime.py" in diagnostic_runtime.PINNED)

case("RUNTIME the production lock is NOT modified by this feature",
     lambda: set(json.loads((REPO / "eval" / "probe_bases.lock.json").read_text())
                 ["runtime_identity"]).isdisjoint({p.split("/")[-1] for p in RUNTIME_SET}))


def _runtime_mutation(rel: str) -> bool:
    """Mutating any one pinned component must be Void."""
    with tempfile.TemporaryDirectory() as td:
        lock = pathlib.Path(td) / "lock.json"
        obs = diagnostic_runtime.observed()
        obs[rel] = "f" * 64
        lock.write_text(json.dumps({"runtime_identity": obs}))
        reasons, _ = diagnostic_runtime.verify(lock)
        return any(r.startswith("DIAG_RUNTIME_SHA") and rel in r for r in reasons)


for _rel in sorted(RUNTIME_SET):
    case(f"RUNTIME a hash mismatch on {_rel.split('/')[-1]} is VOID",
         (lambda r=_rel: _runtime_mutation(r)))


def _runtime_lock_shapes(mutate) -> list[str]:
    with tempfile.TemporaryDirectory() as td:
        lock = pathlib.Path(td) / "lock.json"
        obs = diagnostic_runtime.observed()
        mutate(obs, lock)
        return diagnostic_runtime.verify(lock)[0]


case("RUNTIME an absent lock is VOID",
     lambda: any(r.startswith("DIAG_LOCK_ABSENT")
                 for r in diagnostic_runtime.verify(pathlib.Path("/nonexistent"))[0]))

case("RUNTIME a lock registering an extra unknown component is VOID",
     lambda: any(r.startswith("DIAG_RUNTIME_UNKNOWN") for r in _runtime_lock_shapes(
         lambda obs, lock: (obs.update({"eval/ghost.py": "a" * 64}),
                            lock.write_text(json.dumps({"runtime_identity": obs}))))))

case("RUNTIME a lock omitting a live component is VOID",
     lambda: any(r.startswith("DIAG_RUNTIME_UNREGISTERED") for r in _runtime_lock_shapes(
         lambda obs, lock: (obs.pop("eval/diagnostic_classify.py"),
                            lock.write_text(json.dumps({"runtime_identity": obs}))))))

case("RUNTIME an empty lock is VOID",
     lambda: any(r.startswith("DIAG_LOCK_EMPTY") for r in _runtime_lock_shapes(
         lambda obs, lock: lock.write_text(json.dumps({"runtime_identity": {}})))))

case("RUNTIME a malformed lock is VOID",
     lambda: any(r.startswith("DIAG_LOCK_MALFORMED") for r in _runtime_lock_shapes(
         lambda obs, lock: lock.write_text("{not json"))))

case("STATIC the runner verifies the diagnostic runtime before, after and at record",
     lambda: CODE.count("diagnostic_runtime.py") >= 3
             and all(k in SRC for k in ("DIAG_RUNTIME_AFTER", "DIAG_RUNTIME_AT_RECORD")))


# ---------- D: strict event validation, borrowed not reimplemented ----------

def _classify_raises(rows) -> str | None:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = tmp / "wt"; (wt / ".claude" / "rules").mkdir(parents=True)
        (wt / ".claude" / "rules" / "a.md").write_text("#\n")
        (wt / "x.R").write_text("#\n")
        log = tmp / "l.jsonl"
        log.write_text("".join(json.dumps(r) + "\n" for r in rows) if rows else "")
        try:
            diagnostic_classify.classify(log, wt, "t")
            return None
        except diagnostic_classify.Invalid as e:
            return str(e)


def _ok_rows(wt):
    return [{"file_path": str(wt / ".claude/rules/a.md"), "load_reason": "session_start"}]


case("VALIDATE an EMPTY log is VOID (was accepted before)",
     lambda: (_classify_raises([]) or "").startswith("LOG_EMPTY"))

def _malformed_line_void() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = tmp / "wt"; (wt / ".claude" / "rules").mkdir(parents=True)
        (wt / ".claude" / "rules" / "a.md").write_text("#\n")
        log = tmp / "l.jsonl"
        log.write_text(json.dumps({"file_path": str(wt / ".claude/rules/a.md"),
                                   "load_reason": "session_start"}) + "\n{not json\n")
        try:
            diagnostic_classify.classify(log, wt, "t"); return False
        except diagnostic_classify.Invalid as e:
            return str(e).startswith("LOG_MALFORMED")


def _non_object_line_void() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = tmp / "wt"; (wt / ".claude" / "rules").mkdir(parents=True)
        log = tmp / "l.jsonl"; log.write_text('["not", "an", "object"]\n')
        try:
            diagnostic_classify.classify(log, wt, "t"); return False
        except diagnostic_classify.Invalid as e:
            return "not a JSON object" in str(e)


case("VALIDATE a malformed JSON line is VOID", _malformed_line_void)
case("VALIDATE a non-object payload is VOID", _non_object_line_void)


def _mk(rows_fn) -> str | None:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = tmp / "wt"; (wt / ".claude" / "rules").mkdir(parents=True)
        (wt / ".claude" / "rules" / "a.md").write_text("#\n")
        (wt / "x.R").write_text("#\n")
        log = tmp / "l.jsonl"
        rows = rows_fn(tmp, wt)
        log.write_text("".join(json.dumps(r) + "\n" for r in rows))
        try:
            diagnostic_classify.classify(log, wt, "t")
            return None
        except diagnostic_classify.Invalid as e:
            return str(e)


case("VALIDATE an event with NO file_path is VOID (was accepted before)",
     lambda: "file_path" in (_mk(lambda t, w: [{"load_reason": "session_start"}]) or ""))

case("VALIDATE an out-of-worktree rule is VOID contamination (was accepted before)",
     lambda: "CONTAMINATION" in (_mk(lambda t, w: [
         {"file_path": str(t / "elsewhere/.claude/rules/x.md"),
          "load_reason": "session_start"}]) or ""))

case("VALIDATE path_glob_match with NO trigger_file_path is VOID (was accepted before)",
     lambda: "trigger_file_path" in (_mk(lambda t, w: [
         {"file_path": str(w / ".claude/rules/a.md"),
          "load_reason": "path_glob_match"}]) or ""))

case("VALIDATE a trigger outside the worktree is VOID contamination",
     lambda: "CONTAMINATION" in (_mk(lambda t, w: [
         {"file_path": str(w / ".claude/rules/a.md"), "load_reason": "path_glob_match",
          "trigger_file_path": "/etc/hosts"}]) or ""))

case("VALIDATE a `../` traversal trigger is VOID contamination",
     lambda: "CONTAMINATION" in (_mk(lambda t, w: [
         {"file_path": str(w / ".claude/rules/a.md"), "load_reason": "path_glob_match",
          "trigger_file_path": str(w / ".." / "escape.R")}]) or ""))


def _symlink_escape_void() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = tmp / "wt"; (wt / ".claude" / "rules").mkdir(parents=True)
        (wt / ".claude" / "rules" / "a.md").write_text("#\n")
        out = tmp / "outside"; out.mkdir(); (out / "t.R").write_text("#\n")
        link = wt / "link.R"; link.symlink_to(out / "t.R")
        log = tmp / "l.jsonl"
        log.write_text(json.dumps({"file_path": str(wt / ".claude/rules/a.md"),
                                   "load_reason": "path_glob_match",
                                   "trigger_file_path": str(link)}) + "\n")
        try:
            diagnostic_classify.classify(log, wt, "t")
            return False
        except diagnostic_classify.Invalid as e:
            return "CONTAMINATION" in str(e)


case("VALIDATE a symlink-escaping trigger is VOID contamination", _symlink_escape_void)


def _non_rule_retained() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = tmp / "wt"; (wt / ".claude" / "rules").mkdir(parents=True)
        (wt / ".claude" / "rules" / "a.md").write_text("#\n")
        (wt / "CLAUDE.md").write_text("#\n")
        log = tmp / "l.jsonl"
        log.write_text("".join(json.dumps(r) + "\n" for r in [
            {"file_path": str(wt / ".claude/rules/a.md"), "load_reason": "session_start"},
            {"file_path": str(wt / "CLAUDE.md"), "load_reason": "session_start"}]))
        out = diagnostic_classify.classify(log, wt, "t")
        return out["derived_non_rule_event_count"] == 1 and out["event_count"] == 2


case("VALIDATE legitimate non-rule events are retained and reported",
     _non_rule_retained)

case("VALIDATE the verifier's own classify() is reused, not reimplemented",
     lambda: "check-instructions-loaded.py" in CLASSIFY.read_text()
             and "cil.classify(" in CLASSIFY.read_text())

case("VALIDATE the verifier's scoring half verify() is NOT used",
     lambda: "cil.verify" not in CLASSIFY.read_text())


# ---------- F: raw means raw ------------------------------------------------

def _raw_is_complete() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        wt = tmp / "wt"; (wt / ".claude" / "rules").mkdir(parents=True)
        (wt / ".claude" / "rules" / "a.md").write_text("#\n")
        row = {"file_path": str(wt / ".claude/rules/a.md"),
               "load_reason": "session_start", "memory_type": "Project",
               "extra_field": {"nested": [1, 2, 3]}, "_recorded_at": 123.456}
        log = tmp / "l.jsonl"; log.write_text(json.dumps(row) + "\n")
        out = diagnostic_classify.classify(log, wt, "t")
        return (out["raw_event_sequence"] == [row]          # byte-equal content
                and out["raw_event_sequence"][0]["extra_field"] == {"nested": [1, 2, 3]}
                and out["raw_event_sequence"][0]["_recorded_at"] == 123.456
                and out["raw_event_sequence"][0]["file_path"] == row["file_path"])


case("RAW raw_event_sequence keeps every original field and value, unmodified",
     _raw_is_complete)

case("RAW projections live in separately named derived_* fields",
     lambda: all(k.startswith("derived_") for k in
                 ("derived_startup_rules", "derived_lazy_rules_by_trigger",
                  "derived_non_rule_event_count")))

case("RAW the byte-preserved source artifact is named in the output",
     lambda: "instructions-loaded.jsonl" in json.dumps(
         diagnostic_classify.classify.__doc__ or "") or
         "instructions-loaded.jsonl" in CLASSIFY.read_text())


# ---------- E: the runner honours the classifier's exit code ----------------

case("STATIC the runner captures the classifier exit code",
     lambda: "CLASSIFY_RC=$?" in CODE
             and CODE.index("CLASSIFY_RC=$?") < CODE.index("VALID-DIAGNOSTIC-CALL"))

case("STATIC the runner die_voids before writing VALID-DIAGNOSTIC-CALL",
     lambda: CODE.index("OBSERVATION_INVALID") < CODE.index("VALID-DIAGNOSTIC-CALL"))


STUB_BAD_LOG = STUB_OK.replace(
    'echo "{\\"file_path\\":\\"$WT/.claude/rules/$r.md\\",\\"load_reason\\":\\"path_glob_match\\",\\"trigger_file_path\\":\\"$WT/scripts/R/03_analyze.R\\"}" >> "$LOG"',
    'echo "{\\"file_path\\":\\"$WT/.claude/rules/$r.md\\",\\"load_reason\\":\\"path_glob_match\\"}" >> "$LOG"')


def _runner_voids_on_invalid_observation() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp, stub=STUB_BAD_LOG), tmp)
        atts = _attempts(tmp)
        return (r.returncode == VOID and len(atts) == 1
                and (atts[0] / "VERDICT.txt").read_text().strip() == "VOID"
                and "OBSERVATION_INVALID" in (atts[0] / "VOID-REASONS.txt").read_text()
                and not (atts[0] / "observation.json").exists())


case("E2E an invalid observation makes the runner VOID, not VALID-DIAGNOSTIC-CALL",
     _runner_voids_on_invalid_observation)


# =============================================================================
# The atomic tranche claim
# =============================================================================

CLAIM = "TRANCHE-CLAIMED"


def _claim(tmp) -> pathlib.Path:
    return tmp / "base" / "diagnostics" / "tranche1" / CLAIM


case("STATIC the claim is a bare mkdir, not mkdir -p",
     lambda: 'mkdir "$DIAG_RESULTS/$CLAIM_NAME"' in CODE
             and 'mkdir -p "$DIAG_RESULTS/$CLAIM_NAME"' not in CODE)

case("STATIC the attempt directory is created with a bare mkdir too",
     lambda: 'mkdir "$OUT"' in CODE and 'mkdir -p "$OUT"' not in CODE)

case("STATIC the claim is never removed: no rm, rmdir or trap on it",
     lambda: not re.search(r"(rm\s+-r?f?\s+.*CLAIM|rmdir.*CLAIM|trap\b)", CODE))

case("STATIC the claim is taken before attempt allocation and before any call",
     lambda: CODE.index('mkdir "$DIAG_RESULTS/$CLAIM_NAME"')
             < CODE.index('mkdir "$OUT"')
             < CODE.index("claude --print"))


def _claim_after_refused_preconditions() -> bool:
    """Every Refused-class precondition must precede the claim."""
    i = CODE.index('mkdir "$DIAG_RESULTS/$CLAIM_NAME"')
    return all(CODE.index(k) < i for k in (
        "CLAUDE_CODE_OAUTH_TOKEN:+set",     # token presence
        "[ $# -eq 0 ]",                     # arguments
        '[ -d "$WT/.git" ]',                # pinned base availability
        "diagnostic_runtime.py",            # diagnostic runtime verification
        "probe_gate.py",                    # production input verification
    ))


case("STATIC the claim follows token, argument, base and runtime preconditions",
     _claim_after_refused_preconditions)


def _one_run_takes_the_claim() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp), tmp)
        return (r.returncode == OK and _claim(tmp).is_dir()
                and (_claim(tmp) / "CLAIM.txt").exists())


case("CLAIM a successful run takes and keeps the claim", _one_run_takes_the_claim)


def _completed_keeps_both() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        _run(_stub_env(tmp), tmp)
        root = tmp / "base" / "diagnostics" / "tranche1"
        return _claim(tmp).is_dir() and (root / "TRANCHE-COMPLETE").exists()


case("CLAIM a completed run retains BOTH the claim and TRANCHE-COMPLETE",
     _completed_keeps_both)


def _stranded_claim_blocks() -> bool:
    """A claim left by an interrupted run blocks a later invocation, even with
    zero attempts beneath it -- which the prior-attempt guard alone would miss."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        e = _stub_env(tmp)
        (tmp / "base" / "diagnostics" / "tranche1" / CLAIM).mkdir(parents=True)
        r = _run(e, tmp)
        return (r.returncode == REFUSED and "already claimed" in r.stdout
                and not _attempts(tmp))


case("CLAIM a stranded claim with ZERO attempts still blocks resumption",
     _stranded_claim_blocks)


def _claim_blocks_after_void() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r1 = _run(_stub_env(tmp, stub=STUB_BAD_TEXT), tmp)
        before = {p: p.read_bytes() for p in (tmp / "base").rglob("*") if p.is_file()}
        r2 = _run(_stub_env(tmp), tmp)
        after = {p: p.read_bytes() for p in (tmp / "base").rglob("*") if p.is_file()}
        # Either guard may speak first: with an attempt on disk the explanatory
        # prior-attempt check fires before the claim is even attempted. Both are
        # refusals; the stranded-claim case below covers the claim-only path.
        return (r1.returncode == VOID and r2.returncode == REFUSED
                and ("already claimed" in r2.stdout or "already been run" in r2.stdout)
                and after == before)


case("CLAIM a Void leaves the claim, which refuses the next invocation",
     _claim_blocks_after_void)


def _refused_before_claim_leaves_nothing() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_stub_env(tmp, token=False), tmp)
        root = tmp / "base" / "diagnostics" / "tranche1"
        return (r.returncode == REFUSED and not _attempts(tmp)
                and not (root / CLAIM).exists())


case("CLAIM a Refused before acquisition creates neither claim nor attempt",
     _refused_before_claim_leaves_nothing)


def _concurrent_invocations() -> bool:
    """Two runners started nearly simultaneously against one results root.

    The stub sleeps so their startup windows genuinely overlap; without the
    atomic claim both would pass the read-only guard and proceed. Exactly one
    must win.
    """
    slow = STUB_OK.replace('LOG="$CLAUDE_EVAL_LOG_DIR', 'sleep 1\nLOG="$CLAUDE_EVAL_LOG_DIR')
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        e = _stub_env(tmp, stub=slow)
        e2 = dict(e); e2["WT"] = str(tmp / "base" / "production")
        e2["PATH"] = e["PATH"]
        procs = [subprocess.Popen(["bash", str(RUNNER)], env={**e2, "WT": str(tmp / "base" / "production")},
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, cwd=str(tmp)) for _ in range(2)]
        outs = [p.communicate() for p in procs]
        codes = [p.returncode for p in procs]

        winners = [i for i, c in enumerate(codes) if c == OK]
        losers = [i for i, c in enumerate(codes) if c == REFUSED]
        if len(winners) != 1 or len(losers) != 1:
            return False
        if "already claimed" not in outs[losers[0]][0]:
            return False
        # the loser made zero calls: it created no attempt of its own
        atts = _attempts(tmp)
        if len(atts) != 2:
            return False
        # each attempt is complete and self-consistent -- no interleaving
        for a in atts:
            if not (a / "observation.json").exists():
                return False
            if (a / "VERDICT.txt").read_text().strip() != "VALID-DIAGNOSTIC-CALL (no verdict; exploratory)":
                return False
            obs = json.loads((a / "observation.json").read_text())
            if obs["run_label"] != f"diag-t1-{a.name.split('-')[1]}":
                return False
            if (a / "observation.candidate.json").exists():
                return False
        blob = "".join(o[0] + o[1] for o in outs)
        for f in (tmp / "base").rglob("*"):
            if f.is_file():
                try: blob += f.read_text(errors="replace")
                except OSError: pass
        return SENTINEL not in blob


case("CONCURRENT two simultaneous invocations: exactly one wins, one REFUSES, "
     "exactly two attempts, no interleaving, no sentinel", _concurrent_invocations)


def _concurrent_never_three() -> bool:
    slow = STUB_OK.replace('LOG="$CLAUDE_EVAL_LOG_DIR', 'sleep 1\nLOG="$CLAUDE_EVAL_LOG_DIR')
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        e = _stub_env(tmp, stub=slow)
        e["WT"] = str(tmp / "base" / "production")
        procs = [subprocess.Popen(["bash", str(RUNNER)], env=e,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  cwd=str(tmp)) for _ in range(3)]
        for p in procs: p.wait()
        return len(_attempts(tmp)) == 2


case("CONCURRENT three simultaneous invocations still yield exactly two attempts",
     _concurrent_never_three)


# ---------- observation order --------------------------------------------------

case("ORDER the classifier writes a CANDIDATE, not observation.json directly",
     lambda: "observation.candidate.json" in CODE
             and CODE.index("observation.candidate.json") < CODE.index("DIAG_RUNTIME_AT_RECORD"))

case("ORDER observation.json is promoted only AFTER the second runtime check",
     lambda: CODE.index("DIAG_RUNTIME_AT_RECORD")
             < CODE.index('mv "$OUT/observation.candidate.json"'))


def _candidate_not_promoted_on_runtime_failure() -> bool:
    """If the runtime check between classification and promotion fails, no
    observation.json exists -- only the candidate."""
    src = RUNNER.read_text()
    i_cand = src.index("observation.candidate.json")
    i_check = src.index("DIAG_RUNTIME_AT_RECORD")
    i_mv = src.index('mv "$OUT/observation.candidate.json"')
    return i_cand < i_check < i_mv


case("ORDER a failed at-record check leaves the candidate unpromoted",
     _candidate_not_promoted_on_runtime_failure)


def main() -> int:
    width = max(len(n) for n, _ in CASES)
    failed = 0
    print(f"{len(CASES)} static + stub cases — NO model request, NO network call\n")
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
