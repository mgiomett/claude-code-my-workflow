#!/usr/bin/env python3
"""
test_corrected_preflight_v2.py — static and stub tests for the corrected preflight.

    python3 eval/test_corrected_preflight_v2.py

**No model request. No network call.** Every end-to-end case shadows `claude` on
PATH with a stub emitting a canned transcript and a canned InstructionsLoaded
log, so each guard, scoring and receipt path runs without a session.

The sentinel token is exported into stub runs and asserted absent from every
stream and every written file.
"""

from __future__ import annotations

import atexit
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
# NO hardcoded sibling private archive. This suite is portable: it must pass
# for a clean forker who has no archive, no historical /tmp results and no
# machine-specific state. Anything that needs the archive lives in the
# private historical-revalidation test instead.
RUNNER = REPO / "eval" / "run_corrected_preflight_v2.sh"
PROFILE = REPO / "eval" / "profiles" / "corrected-preflight-v2.json"
PRODUCTION = REPO / "eval" / "profiles" / "production.json"
PIN = REPO / "eval" / "execution_pin.json"
TOKEN_VAR = "CLAUDE_CODE_OAUTH_TOKEN"
SENTINEL = "synthetic-not-a-real-token"
TEST_MODE = "synthetic-suite-only-not-a-live-run"
OK, FAIL, VOID, REFUSED = 0, 1, 3, 9

PROMPT_SHA = "a1544693302621f8525ad5633bcd31208c6dde533506b5cda38133b5ec3d8fee"
PROFILE_SHA = "6f80cf6d82f77aaae146e3c8e16ebaae0f5a54d9c7618305301d8add8eb48109"
SOURCE_SHA = "71be2c23530de7ded69b8eb45c8fdac9ec002d2c74e92cffe4b0920dc5b10a49"
DERIVATION_SHA = "8e1f1117262e355d9c85eb9b0ba9eddcc81a2be5a0425ab655c0381619a93ef8"
AMEND3_SHA = "dfb430397cc84d06a53b2feea622884d855f9446771ecae676a2b08f22fda751"

STARTUP = ["meta-governance", "orchestrator-protocol", "plan-first-workflow",
           "prompt-shaping", "session-logging"]
EIGHT = ["content-invariants", "inference-robustness", "knowledge-base-template",
         "orchestrator-research", "quality-gates", "r-code-conventions",
         "replication-protocol", "tikz-measurement"]

sys.path.insert(0, str(REPO / "eval"))
import corrected_preflight_v2_runtime as CPR      # noqa: E402
import corrected_preflight_v2_receipt as CPRCPT   # noqa: E402
import corrected_preflight_v2_gate as CPGATE      # noqa: E402
import corrected_preflight_v2_contract as CPC     # noqa: E402
import probe_contract                             # noqa: E402

import corrected_preflight_v2_design as CPD      # noqa: E402

CASES: list[tuple[str, object]] = []
def case(name, fn): CASES.append((name, fn))


# ---------- synthetic design inputs: test-only dependency injection -----------
#
# The runner and the receipt writer consult three design inputs that live in the
# private archive. Two of them -- the derivation record and execution amendment
# 3 -- are private documents, and the registered constants are their sha256
# values, so no stand-in can match them. This suite therefore never depends on the
# real archive, even where one is present: every run builds a SYNTHETIC archive
# and injects the two synthetic hashes in place of the two registered ones, so
# the generic runner, receipt, gate and validator logic is exercised identically
# on every machine. (One case deliberately runs the UNINJECTED production gate
# CLI, which resolves the archive as production does; it must refuse on design
# drift whether the real archive is present or absent.) Whether the REAL archive
# matches the registered constants is a fact about private evidence, and is
# tested in the private archive.
#
# What is injected, and where:
#   * the synthetic archive LOCATION reaches subprocesses through the existing
#     CLAUDE_AUDIT_ARCHIVE redirect, which production honours only under the
#     synthetic-suite token and refuses otherwise;
#   * the two synthetic CONSTANTS reach this process by assigning module
#     attributes, and reach subprocesses through a bootstrap that this suite
#     writes into a temporary directory at run time. The bootstrap imports the
#     unmodified production module, applies the same assignments, and calls its
#     main(). Nothing is committed that a live invocation could select: no
#     production file, environment variable or CLI flag gained a seam.
#
# Only the two private-document hashes are replaced. The corrected-profile,
# source-profile and prompt constants stay the registered values, and the
# synthetic design input is a byte copy of the PUBLIC corrected profile, as the
# parity check requires.
#
# The production gate CLI is never given the bootstrap, so a receipt minted under
# synthetic constants cannot open it; that is asserted below.

REGISTERED_DESIGN = dict(CPD.EXPECTED)           # snapshot BEFORE any injection
REGISTERED_RECEIPT = {"derivation_record_sha256": CPRCPT.EXPECTED_DERIVATION_SHA,
                      "amendment_3_sha256": CPRCPT.EXPECTED_AMENDMENT3_SHA}

_FIXTURE = pathlib.Path(tempfile.mkdtemp(prefix="cpf2-synthetic-design-"))
atexit.register(shutil.rmtree, _FIXTURE, True)
SYN_ARCHIVE = _FIXTURE / "archive"

# Layout comes from the production module, so the fixture cannot drift from it.
_ROOT, _PATHS = CPD.archive_root(), CPD.paths()
REL = {k: _PATHS[k].relative_to(_ROOT)
       for k in ("design_input", "derivation_record", "amendment_3")}


def write_synthetic_archive(root: pathlib.Path) -> dict:
    """Lay out a complete synthetic archive and return its two injected hashes."""
    for rel in REL.values():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / REL["design_input"]).write_bytes(PROFILE.read_bytes())   # public bytes
    (root / REL["derivation_record"]).write_text(json.dumps(
        {"synthetic": True, "purpose": "portable test fixture",
         "note": "not the registered derivation record"}, indent=2) + "\n")
    (root / REL["amendment_3"]).write_text(
        "# SYNTHETIC execution amendment 3\n\n"
        "Portable test fixture. Not the registered amendment.\n")
    return {"derivation_record_sha256":
                hashlib.sha256((root / REL["derivation_record"]).read_bytes()).hexdigest(),
            "amendment_3_sha256":
                hashlib.sha256((root / REL["amendment_3"]).read_bytes()).hexdigest()}


SYN_EXPECTED = write_synthetic_archive(SYN_ARCHIVE)

BOOTSTRAP = _FIXTURE / "inject_design.py"
BOOTSTRAP.write_text(f'''\
"""Test-only. Written by test_corrected_preflight_v2.py into a temp dir."""
import json, os, pathlib, sys

TARGETS = {{"corrected_preflight_v2_design", "corrected_preflight_v2_receipt"}}


def apply(D, R, cfg):
    """Replace ONLY the two private-document constants, and point the receipt
    writer at the synthetic archive. Optional lock/pin use the receipt module's
    existing Python-internal seams."""
    D.EXPECTED.update(cfg["expected"])
    R.EXPECTED_DERIVATION_SHA = cfg["expected"]["derivation_record_sha256"]
    R.EXPECTED_AMENDMENT3_SHA = cfg["expected"]["amendment_3_sha256"]
    a = pathlib.Path(cfg["archive"])
    R.ARCHIVE = a
    R.DESIGN_INPUT = a / cfg["rel"]["design_input"]
    R.DERIVATION = a / cfg["rel"]["derivation_record"]
    R.AMENDMENT3 = a / cfg["rel"]["amendment_3"]
    if cfg.get("lock"):
        R._TEST_LOCK_OVERRIDE = cfg["lock"]
    if cfg.get("pin"):
        R._TEST_PIN_OVERRIDE = cfg["pin"]


def run(argv):
    cfg = json.loads(pathlib.Path(argv[1]).read_text())
    evald = pathlib.Path(cfg["eval"]).resolve()   # the checkout this shim serves
    rest = argv[2:]
    script = pathlib.Path(rest[0]) if rest and not rest[0].startswith("-") else None
    if script is None or script.resolve().parent != evald or script.stem not in TARGETS:
        os.execv(sys.executable, [sys.executable, *rest])   # everything else: untouched
    sys.path.insert(0, str(evald))
    import corrected_preflight_v2_design as D
    import corrected_preflight_v2_receipt as R
    apply(D, R, cfg)
    sys.argv = [str(script), *rest[1:]]
    sys.exit((D if script.stem == "corrected_preflight_v2_design" else R).main())


if __name__ == "__main__":
    run(sys.argv)
''')


def _cfg(path: pathlib.Path, lock=None, pin=None,
         eval_dir: pathlib.Path = REPO / "eval") -> pathlib.Path:
    path.write_text(json.dumps({
        "eval": str(eval_dir),
        "expected": SYN_EXPECTED, "archive": str(SYN_ARCHIVE),
        "rel": {k: str(v) for k, v in REL.items()},
        "lock": str(lock) if lock else None, "pin": str(pin) if pin else None}))
    return path


# Design-only configuration: what the RUNNER's subprocesses get. No lock or pin
# seam, so the runner's own canonical-lock refusal stays exactly as in production.
DESIGN_ONLY_CFG = _cfg(_FIXTURE / "design-only.json")

_spec = importlib.util.spec_from_file_location("_cpf2_inject_design", BOOTSTRAP)
INJECT = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(INJECT)
INJECT.apply(CPD, CPRCPT, json.loads(DESIGN_ONLY_CFG.read_text()))   # this process


def install_python_shim(bindir: pathlib.Path, cfg: pathlib.Path = DESIGN_ONLY_CFG) -> None:
    """Shadow `python3` on the runner's PATH with the design-only bootstrap."""
    shim = bindir / "python3"
    shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{BOOTSTRAP}" '
                    f'"{cfg}" "$@"\n')
    shim.chmod(0o755)


def injected_cli(tmp: pathlib.Path, script: str, *args: str) -> subprocess.CompletedProcess:
    """Run an eval CLI directly with the synthetic design constants AND the
    fixture's lock and pin, so a refusal can only come from what the case tampered."""
    cfg = _cfg(tmp / "inject-full.json", lock=tmp / "lock.json", pin=tmp / "pin.json")
    return subprocess.run([sys.executable, str(BOOTSTRAP), str(cfg),
                           str(REPO / "eval" / script), *args],
                          capture_output=True, text=True)


SRC = RUNNER.read_text(encoding="utf-8")
CODE = "\n".join(l for l in SRC.splitlines() if not l.lstrip().startswith("#"))


# ---------- static: identity, secrets, overrides -----------------------------

for _label, _rx in [
    ("ps invocation", re.compile(r"(?<![A-Za-z_])ps\s+(-|e?ww)")),
    ("sysctl", re.compile(r"\bsysctl\b")),
    ("keychain", re.compile(r"\bsecurity\s+find|\bKeychain\b", re.I)),
    ("pbpaste", re.compile(r"\bpbpaste\b")),
    ("parent-process probing", re.compile(r"\bPPID\b|/proc/\d")),
    ("credential file read", re.compile(r"credentials\.json")),
    ("environment listing", re.compile(r"^\s*(env|printenv)\s*(\||>|$)", re.M)),
    ("token as argv", re.compile(r"--[a-z-]*token[a-z-]*[= ]")),
]:
    case(f"STATIC runner contains no {_label}", (lambda rx=_rx: rx.search(CODE) is None))

def _token_presence_only() -> bool:
    """The variable may be NAMED in prose; it may only be EXPANDED as
    ${VAR:+set}. Any other expansion could reach a log or argv."""
    for m in re.finditer(re.escape(TOKEN_VAR), CODE):
        line = CODE.splitlines()[CODE[:m.start()].count("\n")]
        if "${%s:+set}" % TOKEN_VAR in line:
            continue
        if re.search(r'"?\$\{?%s' % re.escape(TOKEN_VAR), line):
            return False
    return True


case("STATIC the token is only ever EXPANDED as ${VAR:+set}", _token_presence_only)
case("STATIC the runner takes no arguments", lambda: "[ $# -eq 0 ]" in CODE)
case("STATIC call count is a constant with no override",
     lambda: re.search(r"^CALLS=2\b", CODE, re.M) and not re.search(r"CALLS=\$\{[^}]*CALLS", CODE))
case("STATIC verifier exits are handled distinctly (0/1/3/other)",
     lambda: all(k in CODE for k in ("0) PASSED=", "1) die_fail", "3) die_void",
                                     "*) die_void")))
case("STATIC scoring uses check-instructions-loaded.py with the corrected profile",
     lambda: "check-instructions-loaded.py" in CODE and '--profile "$PROFILE"' in CODE)
case("STATIC the diagnostic classifier is NOT used for scoring",
     lambda: "diagnostic_classify" not in CODE)
case("STATIC no bespoke set comparison decides PASS/FAIL",
     lambda: "observed-sets.json" in CODE and CODE.index("check-instructions-loaded.py")
             < CODE.index("PASSED=$((PASSED+1))"))
case("STATIC call 2 runs only after call 1 PASSes (die_fail/die_void exit the loop)",
     lambda: CODE.index("die_fail") < CODE.index("cumulative spend"))
case("STATIC the claim is a bare mkdir taken before attempt allocation",
     lambda: 'mkdir "$RESULTS/$CLAIM_NAME"' in CODE
             and CODE.index('mkdir "$RESULTS/$CLAIM_NAME"') < CODE.index('mkdir "$OUT"'))
case("STATIC attempts are created with a bare mkdir, never -p",
     lambda: 'mkdir "$OUT"' in CODE and 'mkdir -p "$OUT"' not in CODE)
case("STATIC the claim is never removed automatically",
     lambda: not re.search(r"(rm\s+-r?f?\s+.*CLAIM|rmdir.*CLAIM|trap\b)", CODE))
case("STATIC only the corrected receipt name may be written",
     lambda: "CORRECTED-PREFLIGHT-V2-PASS-RECEIPT.json" in SRC
             and "PASS-RECEIPT.json" not in CODE.replace(
                 "CORRECTED-PREFLIGHT-V2-PASS-RECEIPT.json", ""))
case("STATIC the runner verifies the prompt hash before calling",
     lambda: PROMPT_SHA in SRC and CODE.index(PROMPT_SHA) < CODE.index("claude --print"))

OVERRIDES = ["CLAUDE_AUDIT_ARCHIVE", "PROBE_PIN", "PROBE_LOCK", "PROBE_BASE", "PROBE_RESULTS",
             "PROBE_WALLCLOCK", "PROBE_SETTLE", "PROBE_SETTLE_CEILING",
             "CPF2_RESULTS", "CPF2_PROFILE", "CPF2_CALLS"]


def _live_override(var) -> bool:
    env = {k: v for k, v in os.environ.items() if k not in OVERRIDES}
    env.pop("PROBE_TEST_MODE", None)
    env[var] = "x"; env[TOKEN_VAR] = SENTINEL
    r = subprocess.run(["bash", str(RUNNER)], capture_output=True, text=True, env=env)
    return r.returncode == REFUSED and var in r.stderr and SENTINEL not in (r.stdout + r.stderr)


def _live_archive_override() -> bool:
    """CLAUDE_AUDIT_ARCHIVE is refused by the DESIGN gate, not by the runner's
    override lockout. In a live run the design gate is reached only after the
    pinned executable, the registered probe base and the probe lock all match,
    and live mode forbids redirecting any of them, so no portable fixture can
    reach it through the runner. The earlier generic input gate answers first,
    and its message names no variable: a diagnostic-ordering defect that is
    still open, not a security hole.

    So the portable assertion is split into the two properties that together
    carry the guarantee: the live runner REFUSES without leaking the token, and
    the design gate itself -- invoked exactly as the runner invokes it, in the
    same live environment -- refuses and names the variable."""
    v = "CLAUDE_AUDIT_ARCHIVE"
    env = {k: val for k, val in os.environ.items() if k not in OVERRIDES}
    env.pop("PROBE_TEST_MODE", None)
    env[v] = "x"; env[TOKEN_VAR] = SENTINEL
    r = subprocess.run(["bash", str(RUNNER)], capture_output=True, text=True, env=env)
    d = subprocess.run([sys.executable, str(REPO / "eval" / "corrected_preflight_v2_design.py"),
                        "verify"], capture_output=True, text=True, env=env)
    return (r.returncode == REFUSED and SENTINEL not in (r.stdout + r.stderr)
            and d.returncode != 0 and v in d.stderr
            and SENTINEL not in (d.stdout + d.stderr))


def _override_case(v: str):
    return _live_archive_override if v == "CLAUDE_AUDIT_ARCHIVE" \
        else (lambda: _live_override(v))


for _v in OVERRIDES:
    case(f"OVERRIDE a live run with {_v} REFUSES", _override_case(_v))


# ---------- profile installation and parity ----------------------------------

case("PROFILE the installed public copy matches the registered hash",
     lambda: hashlib.sha256(PROFILE.read_bytes()).hexdigest() == PROFILE_SHA)
# Archive parity ("byte-identical to the archived design input") is a fact about
# the private archive, not about this code. It lives in the private
# historical-revalidation test.
case("PROFILE production.json is untouched",
     lambda: hashlib.sha256(PRODUCTION.read_bytes()).hexdigest() == SOURCE_SHA)
case("PROFILE exactly one registered trigger, mode integration-probe",
     lambda: (lambda p: list(p["triggers"]) == ["scripts/R/03_analyze.R"]
              and p["mode"] == "integration-probe"
              and p["unregistered_trigger_policy"] == "fail")(json.loads(PROFILE.read_text())))
case("PROFILE the eight-rule R expectation includes quality-gates.md",
     lambda: json.loads(PROFILE.read_text())["triggers"]["scripts/R/03_analyze.R"]["required"]
             == json.loads(PRODUCTION.read_text())["triggers"]["scripts/R/03_analyze.R"]["required"])


# ---------- fixtures ----------------------------------------------------------

def _wt(tmp) -> pathlib.Path:
    wt = tmp / "base" / "production"
    (wt / ".claude" / "rules").mkdir(parents=True, exist_ok=True)
    (wt / ".claude" / "settings.json").write_bytes((REPO / "eval" / "settings.eval.json").read_bytes())
    (wt / "scripts" / "R").mkdir(parents=True, exist_ok=True)
    (wt / "scripts" / "R" / "03_analyze.R").write_text("# f\n")
    for r in STARTUP + EIGHT + ["cross-artifact-review"]:
        (wt / ".claude" / "rules" / f"{r}.md").write_text("# f\n")
    subprocess.run(["git", "-C", str(wt), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(wt), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(wt), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "b"], check=True, capture_output=True)
    return wt


def _stub(rules=None, reads=None, final="PROBE COMPLETE", cost="0.25",
          rc=0, no_log=False, model="claude-opus-5") -> str:
    rules = EIGHT if rules is None else rules
    reads = ["scripts/R/03_analyze.R"] if reads is None else reads
    log = "" if no_log else (
        "".join(f'echo "{{\\"file_path\\":\\"$WT/.claude/rules/{r}.md\\",'
                f'\\"load_reason\\":\\"session_start\\"}}" >> "$LOG"\n' for r in STARTUP)
        + "".join(f'echo "{{\\"file_path\\":\\"$WT/.claude/rules/{r}.md\\",'
                  f'\\"load_reason\\":\\"path_glob_match\\",'
                  f'\\"trigger_file_path\\":\\"$WT/scripts/R/03_analyze.R\\"}}" >> "$LOG"\n'
                  for r in rules))
    tool = ",".join('{"type":"tool_use","name":"Read","input":{"file_path":"%s"}}' % p
                    for p in reads)
    return f"""#!/usr/bin/env bash
if [ "${{1:-}}" = "--version" ]; then echo "%(ver)s (Claude Code)"; exit 0; fi
LOG="$CLAUDE_EVAL_LOG_DIR/instructions-loaded-$CLAUDE_EVAL_RUN_ID.jsonl"
mkdir -p "$CLAUDE_EVAL_LOG_DIR"
{log}cat <<JSON
{{"type":"system","subtype":"init","model":"{model}"}}
{{"type":"assistant","request_id":"r1","message":{{"model":"{model}","content":[{tool}]}}}}
{{"type":"assistant","request_id":"r1","message":{{"model":"{model}","content":[{{"type":"text","text":"{final}"}}]}}}}
{{"type":"result","subtype":"success","is_error":false,"result":"{final}","num_turns":2,"total_cost_usd":{cost}}}
JSON
exit {rc}
"""


def _env(tmp, stub_text=None, ver=None, token=True) -> dict:
    bindir = tmp / "bin"; bindir.mkdir(parents=True, exist_ok=True)
    install_python_shim(bindir)   # synthetic design constants, nothing else
    s = bindir / "claude"
    s.write_text((stub_text or _stub()) % {"ver": ver or "9.9.9"})
    s.chmod(0o755)
    real_pin = json.loads(PIN.read_text())
    pin = dict(real_pin)
    pin["claude_version_number"] = ver or "9.9.9"
    pin["sha256"] = hashlib.sha256(s.read_bytes()).hexdigest()
    (tmp / "pin.json").write_text(json.dumps(pin))
    wt = tmp / "base" / "production"
    head = subprocess.run(["git", "-C", str(wt), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    canon = (REPO / "eval" / "settings.eval.json").read_bytes()
    import probe_gate
    (tmp / "lock.json").write_text(json.dumps({
        "bases": {"production": {"commit": head}},
        "settings_sha256": hashlib.sha256(canon).hexdigest(),
        "profiles": {"production": hashlib.sha256(PRODUCTION.read_bytes()).hexdigest()},
        "verifier_identity": probe_gate.verifier_identity(),
        "runtime_identity": probe_gate.runtime_identity(),
        "settings_canonical_sha256": hashlib.sha256(canon).hexdigest(),
        "claude_version": real_pin["claude_version_number"],
        "claude_sha256": real_pin["sha256"]}))
    e = dict(os.environ)
    e["PATH"] = f"{bindir}:{e['PATH']}"
    e["PROBE_TEST_MODE"] = TEST_MODE
    e["CLAUDE_AUDIT_ARCHIVE"] = str(SYN_ARCHIVE)   # honoured only under the token
    e["PROBE_PIN"] = str(tmp / "pin.json"); e["PROBE_LOCK"] = str(tmp / "lock.json")
    e["PROBE_BASE"] = str(tmp / "base")
    e["CPF2_RESULTS"] = str(tmp / "base" / "corrected-preflight-v2")
    e["PROBE_SETTLE"] = "0.2"; e["PROBE_SETTLE_CEILING"] = "8"; e["PROBE_WALLCLOCK"] = "60"
    e["WT"] = str(wt)
    if token: e[TOKEN_VAR] = SENTINEL
    else: e.pop(TOKEN_VAR, None)
    return e


def _run(env, tmp): return subprocess.run(["bash", str(RUNNER)], capture_output=True,
                                          text=True, env=env, cwd=str(tmp))
def _res(tmp): return tmp / "base" / "corrected-preflight-v2"
def _atts(tmp):
    d = _res(tmp)
    return sorted(d.glob("attempt-*")) if d.exists() else []
def _receipt(tmp): return _res(tmp) / CPRCPT.RECEIPT_NAME


# ---------- end-to-end --------------------------------------------------------

def _two_pass() -> bool:
    """Two ideal calls both PASS, and BOTH attempts stay marked PASS.

    The runner then refuses to mint, because a synthetic worktree is not in the
    canonical public lock -- that refusal is the point of the sanitized-
    environment change. What this case guards is that a post-loop refusal does
    not relabel attempt-002, which genuinely passed.
    """
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        old = (CPRCPT._TEST_LOCK_OVERRIDE, CPRCPT._TEST_PIN_OVERRIDE)
        CPRCPT._TEST_LOCK_OVERRIDE = CPRCPT._TEST_PIN_OVERRIDE = None
        try:
            r = _run(_env(tmp), tmp)
        finally:
            CPRCPT._TEST_LOCK_OVERRIDE, CPRCPT._TEST_PIN_OVERRIDE = old
        atts = _atts(tmp)
        return (len(atts) == 2
                and all((a / "VERDICT.txt").read_bytes() == b"PASS\n" for a in atts)
                and not _receipt(tmp).exists()
                and r.returncode == VOID
                and (_res(tmp) / "TRANCHE-VOID.txt").is_file())


case("E2E two ideal calls both PASS and neither is relabelled by a post-loop refusal",
     _two_pass)


def _minted_receipt_is_unique() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        return (_receipt(tmp).is_file()
                and len(list(res.rglob(CPRCPT.RECEIPT_NAME))) == 1
                and CPRCPT.verify_receipt(res / CPRCPT.RECEIPT_NAME, wt) == [])


case("E2E a minted receipt is unique and verifies clean (positive control)",
     _minted_receipt_is_unique)


def _call1_fail() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        short = [r for r in EIGHT if r != "quality-gates"]
        r = _run(_env(tmp, _stub(rules=short)), tmp)
        return (r.returncode == FAIL and len(_atts(tmp)) == 1
                and not _receipt(tmp).exists()
                and (_atts(tmp)[0] / "VERDICT.txt").read_text().strip() == "FAIL")


case("E2E a valid call-1 FAIL stops after one call and writes no receipt", _call1_fail)


def _call1_void() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_env(tmp, _stub(final="WRONG")), tmp)
        return (r.returncode == VOID and len(_atts(tmp)) == 1
                and not _receipt(tmp).exists() and "NO preflight verdict" in r.stdout)


case("E2E a call-1 Void stops with no verdict and no receipt", _call1_void)


def _second_call_bad(stub_second) -> tuple[int, int, bool]:
    """Call 1 ideal, call 2 perturbed, by swapping the stub between calls."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        e = _env(tmp)
        bindir = pathlib.Path(e["PATH"].split(":")[0])
        wrapper = bindir / "claude"
        good = (_stub() % {"ver": "9.9.9"})
        bad = (stub_second % {"ver": "9.9.9"})
        marker = tmp / "call2"
        wrapper.write_text("#!/usr/bin/env bash\n"
                           'if [ "${1:-}" = "--version" ]; then echo "9.9.9 (Claude Code)"; exit 0; fi\n'
                           f'if [ -e "{marker}" ]; then exec bash "{bindir}/bad.sh" "$@"; fi\n'
                           f'touch "{marker}"; exec bash "{bindir}/good.sh" "$@"\n')
        wrapper.chmod(0o755)
        (bindir / "good.sh").write_text(good); (bindir / "bad.sh").write_text(bad)
        # the pin must hash the wrapper, which is what `claude` resolves to
        pin = json.loads(pathlib.Path(e["PROBE_PIN"]).read_text())
        pin["sha256"] = hashlib.sha256(wrapper.read_bytes()).hexdigest()
        pathlib.Path(e["PROBE_PIN"]).write_text(json.dumps(pin))
        r = _run(e, tmp)
        return r.returncode, len(_atts(tmp)), _receipt(tmp).exists()


case("E2E call 1 PASS then call 2 FAIL creates no receipt",
     lambda: _second_call_bad(_stub(rules=[r for r in EIGHT if r != "quality-gates"]))
             == (FAIL, 2, False))

case("E2E call 1 PASS then call 2 Void creates no receipt",
     lambda: _second_call_bad(_stub(final="WRONG")) == (VOID, 2, False))


def _no_log_void() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_env(tmp, _stub(no_log=True)), tmp)
        return r.returncode == VOID and not _receipt(tmp).exists()


case("E2E a missing source log is Void (settlement), no receipt", _no_log_void)


def _rule_read_void() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_env(tmp, _stub(reads=["scripts/R/03_analyze.R",
                                        ".claude/rules/quality-gates.md"])), tmp)
        a = _atts(tmp)
        return (r.returncode == VOID and len(a) == 1
                and "CPF2_FORBIDDEN_RULE_READ" in (a[0] / "VOID-REASONS.txt").read_text())


case("E2E an explicit quality-gates.md Read is VOID", _rule_read_void)

case("CONTRACT reading any .claude/rules file is VOID",
     lambda: any(x.startswith("CPF2_FORBIDDEN_RULE_READ") for x in
                 CPC.check(_mk_stream(), 0, False)[0]))


def _mk_stream():
    d = pathlib.Path(tempfile.mkdtemp())
    ev = [{"type": "system", "subtype": "init", "model": "claude-opus-5"},
          {"type": "assistant", "request_id": "r", "message": {"model": "claude-opus-5",
           "content": [{"type": "tool_use", "name": "Read",
                        "input": {"file_path": "scripts/R/03_analyze.R"}},
                       {"type": "tool_use", "name": "Read",
                        "input": {"file_path": ".claude/rules/summary-parity.md"}}]}},
          {"type": "assistant", "request_id": "r", "message": {"model": "claude-opus-5",
           "content": [{"type": "text", "text": "PROBE COMPLETE"}]}},
          {"type": "result", "subtype": "success", "is_error": False,
           "result": "PROBE COMPLETE", "num_turns": 2, "total_cost_usd": 0.2}]
    p = d / "s.jsonl"; p.write_text("".join(json.dumps(e) + "\n" for e in ev))
    return p


def _sentinel_absent() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_env(tmp), tmp)
        blob = r.stdout + r.stderr
        for p in (tmp / "base").rglob("*"):
            if p.is_file():
                try: blob += p.read_text(errors="replace")
                except OSError: pass
        return SENTINEL not in blob


case("E2E the sentinel token appears in no stream and no written file", _sentinel_absent)

case("E2E no token REFUSES with no attempt",
     lambda: (lambda tmp: None)(None) or _no_token())


def _no_token() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r = _run(_env(tmp, token=False), tmp)
        return r.returncode == REFUSED and not _atts(tmp) and not (_res(tmp)).exists()


def _sequential_rerun() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        r1 = _run(_env(tmp), tmp)
        before = {p: p.read_bytes() for p in (tmp / "base").rglob("*") if p.is_file()}
        r2 = _run(_env(tmp), tmp)
        after = {p: p.read_bytes() for p in (tmp / "base").rglob("*") if p.is_file()}
        return (r1.returncode in (OK, VOID) and r2.returncode == REFUSED
                and "already claimed" in r2.stdout and after == before)


case("AUTH a sequential rerun is REFUSED and changes no byte", _sequential_rerun)


def _concurrent() -> bool:
    slow = _stub().replace('LOG="$CLAUDE_EVAL_LOG_DIR', 'sleep 1\nLOG="$CLAUDE_EVAL_LOG_DIR')
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        e = _env(tmp, slow)
        procs = [subprocess.Popen(["bash", str(RUNNER)], env=e, cwd=str(tmp),
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True) for _ in range(2)]
        outs = [p.communicate() for p in procs]
        codes = [p.returncode for p in procs]
        # exactly one owner: one process runs, every other is REFUSED
        owners = [c for c in codes if c != REFUSED]
        return (len(owners) == 1 and codes.count(REFUSED) == len(codes) - 1
                and len(_atts(tmp)) == 2)


case("AUTH concurrent launches yield exactly one owner and one receipt", _concurrent)


def _attempt_collision() -> bool:
    """A pre-created attempt-001 must make allocation refuse, not overwrite."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        e = _env(tmp)
        res = _res(tmp); (res / "attempt-001").mkdir(parents=True)
        sentinel = res / "attempt-001" / "keep.txt"; sentinel.write_text("keep\n")
        before = sentinel.read_bytes()
        r = _run(e, tmp)
        # the claim guard fires first (results root already exists with an attempt)
        return r.returncode in (REFUSED, VOID) and sentinel.read_bytes() == before


case("AUTH a pre-existing attempt is never written into", _attempt_collision)


# ---------- manifests ---------------------------------------------------------

def _manifest_case(mutate) -> bool:
    with tempfile.TemporaryDirectory() as td:
        a = pathlib.Path(td) / "attempt-001"; a.mkdir()
        (a / "one.txt").write_text("alpha\n")
        (a / "sub").mkdir(); (a / "sub" / "two.txt").write_text("beta\n")
        CPRCPT.write_manifest(a)
        if CPRCPT.verify_manifest(a):
            return False
        mutate(a)
        return bool(CPRCPT.verify_manifest(a))


case("MANIFEST an unmutated attempt verifies clean", lambda: _manifest_case(lambda a: None) is False)
case("MANIFEST mutating an artifact invalidates verification",
     lambda: _manifest_case(lambda a: (a / "one.txt").write_text("changed\n")))
case("MANIFEST adding an artifact invalidates verification",
     lambda: _manifest_case(lambda a: (a / "new.txt").write_text("x\n")))
case("MANIFEST deleting an artifact invalidates verification",
     lambda: _manifest_case(lambda a: (a / "one.txt").unlink()))


def _manifest_properties() -> bool:
    with tempfile.TemporaryDirectory() as td:
        a = pathlib.Path(td) / "attempt-001"; a.mkdir()
        for n in ("b.txt", "a.txt", "C.txt"):
            (a / n).write_text(n)
        p, h = CPRCPT.write_manifest(a)
        m = json.loads(p.read_text())
        paths = [e["path"] for e in m["entries"]]
        return (paths == sorted(paths, key=lambda s: s.encode())
                and CPRCPT.MANIFEST_NAME not in paths
                and h == hashlib.sha256(p.read_bytes()).hexdigest())


case("MANIFEST excludes itself, sorts bytewise, and hashes its own bytes",
     _manifest_properties)


# ---------- receipt and gate --------------------------------------------------

def _built(tmp):
    """Two PASS attempts plus a minted receipt, for receipt/gate tests.

    The runner itself now REFUSES to mint under a sanitized environment, because
    a synthetic worktree is not in the canonical public lock -- that refusal is
    the new protection and is asserted separately by
    `_runner_refuses_to_mint_off_canonical`. To exercise receipt and gate
    semantics we therefore mint in-process through the Python-internal seam,
    which the installed CLI cannot select.
    """
    _wt(tmp)
    e = _env(tmp)
    _run(e, tmp)                       # produces attempt-001/002, both PASS
    res, wt = _res(tmp), tmp / "base" / "production"
    CPRCPT._TEST_LOCK_OVERRIDE = e["PROBE_LOCK"]
    CPRCPT._TEST_PIN_OVERRIDE = e["PROBE_PIN"]
    CPGATE.R._TEST_LOCK_OVERRIDE = e["PROBE_LOCK"]
    CPGATE.R._TEST_PIN_OVERRIDE = e["PROBE_PIN"]
    rp = res / CPRCPT.RECEIPT_NAME
    if not rp.exists() and (res / "attempt-002").is_dir():
        CPRCPT.write_receipt([res / "attempt-001", res / "attempt-002"], wt, rp)
        # the exact marker a successful live run writes
        (res / CPRCPT.COMPLETE_MARKER).write_text(CPRCPT.COMPLETE_TEXT)
    return res, wt


def _runner_refuses_to_mint_off_canonical() -> bool:
    """A live runner cannot mint against a lock its caller supplied."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        old = (CPRCPT._TEST_LOCK_OVERRIDE, CPRCPT._TEST_PIN_OVERRIDE)
        CPRCPT._TEST_LOCK_OVERRIDE = CPRCPT._TEST_PIN_OVERRIDE = None
        try:
            r = _run(_env(tmp), tmp)
        finally:
            CPRCPT._TEST_LOCK_OVERRIDE, CPRCPT._TEST_PIN_OVERRIDE = old
        return (len(_atts(tmp)) == 2 and not _receipt(tmp).exists()
                and r.returncode == VOID)


case("LOCK the runner refuses to mint against a caller-supplied lock "
     "(sanitized environment, canonical lock only)",
     _runner_refuses_to_mint_off_canonical)


def _receipt_case(mutate) -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        rp = res / CPRCPT.RECEIPT_NAME
        if not rp.is_file():
            return False
        if CPRCPT.verify_receipt(rp, wt):
            return False                       # must be valid before mutation
        mutate(rp, res)
        return bool(CPRCPT.verify_receipt(rp, wt))


def _edit(rp, fn):
    d = json.loads(rp.read_text()); fn(d)
    rp.write_bytes(CPRCPT.canonical_dump(d))


case("RECEIPT a fresh receipt verifies clean", lambda: _receipt_case(lambda rp, res: None) is False)
case("RECEIPT a mutated bound field is rejected",
     lambda: _receipt_case(lambda rp, res: _edit(rp, lambda d: d.update(
         {"corrected_profile_sha256": "f" * 64}))))
case("RECEIPT a missing field is rejected",
     lambda: _receipt_case(lambda rp, res: _edit(rp, lambda d: d.pop("prompt_sha256"))))
case("RECEIPT an extra field is rejected",
     lambda: _receipt_case(lambda rp, res: _edit(rp, lambda d: d.update({"extra": 1}))))
case("RECEIPT one attempt instead of two is rejected",
     lambda: _receipt_case(lambda rp, res: _edit(rp, lambda d: d.__setitem__(
         "attempts", d["attempts"][:1]))))
case("RECEIPT three attempts is rejected",
     lambda: _receipt_case(lambda rp, res: _edit(rp, lambda d: d.__setitem__(
         "attempts", d["attempts"] + [d["attempts"][0]]))))
case("RECEIPT a mutated attempt artifact is rejected",
     lambda: _receipt_case(lambda rp, res: (res / "attempt-001" / "prompt.txt").write_text("x")))
case("RECEIPT a wrong receipt_type is rejected",
     lambda: _receipt_case(lambda rp, res: _edit(rp, lambda d: d.update(
         {"receipt_type": "exploratory"}))))


def _receipt_side(reasons):
    """Reasons attributable to the receipt, excluding the separate arm check."""
    return [r for r in reasons if not r.startswith("ARM_INPUTS")]


def _gate_open() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        return _receipt_side(CPGATE.check("x1-baseline", wt, wt, res)) == []


case("GATE a valid corrected receipt opens the gate", _gate_open)


def _gate_case(mutate) -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        if _receipt_side(CPGATE.check("x1-baseline", wt, wt, res)):
            return False
        mutate(res)
        return bool(_receipt_side(CPGATE.check("x1-baseline", wt, wt, res)))


case("GATE the original PASS-RECEIPT.json cannot open it",
     lambda: _gate_case(lambda res: ((res / CPRCPT.RECEIPT_NAME).unlink(),
                                     (res / "PASS-RECEIPT.json").write_text("{}"))))
case("GATE a bare PASSED file cannot open it",
     lambda: _gate_case(lambda res: ((res / CPRCPT.RECEIPT_NAME).unlink(),
                                     (res / "PASSED").write_text(""))))
case("GATE an exploratory observation.json cannot open it",
     lambda: _gate_case(lambda res: ((res / CPRCPT.RECEIPT_NAME).unlink(),
                                     (res / "observation.json").write_text("{}"))))
case("GATE a malformed receipt cannot open it",
     lambda: _gate_case(lambda res: (res / CPRCPT.RECEIPT_NAME).write_text("{not json")))
case("GATE with no receipt at all, X1 stays LOCKED",
     lambda: _gate_case(lambda res: (res / CPRCPT.RECEIPT_NAME).unlink()))


# ---------- scoring separation -----------------------------------------------

def _profile_score(profile: pathlib.Path, rules) -> int:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); wt = _wt(tmp)
        rows = [{"file_path": str(wt / ".claude/rules" / f"{r}.md"),
                 "load_reason": "session_start"} for r in STARTUP]
        rows += [{"file_path": str(wt / ".claude/rules" / f"{r}.md"),
                  "load_reason": "path_glob_match",
                  "trigger_file_path": str(wt / "scripts/R/03_analyze.R")} for r in rules]
        log = tmp / "l.jsonl"
        log.write_text("".join(json.dumps(r) + "\n" for r in rows))
        return subprocess.run(
            [sys.executable, str(REPO / "scripts" / "check-instructions-loaded.py"),
             "--verify", "--profile", str(profile), "--log", str(log),
             "--worktree", str(wt), "--settle", "0.1", "--timeout", "5"],
            capture_output=True, text=True).returncode


case("SCORE the production profile CANNOT pass the one-Read ideal fixture",
     lambda: _profile_score(PRODUCTION, EIGHT) == 1)
case("SCORE the corrected profile passes the ideal fixture",
     lambda: _profile_score(PROFILE, EIGHT) == 0)
case("SCORE the corrected profile FAILS when quality-gates.md is missing",
     lambda: _profile_score(PROFILE, [r for r in EIGHT if r != "quality-gates"]) == 1)

case("SCORE the diagnostic classifier cannot substitute (it emits no verdict)",
     lambda: (lambda m: "verify" not in m and "PASS" not in m)(
         (REPO / "eval" / "diagnostic_classify.py").read_text().split('"""')[2]))


# ---------- design constants and drift ---------------------------------------

# "DESIGN registered constants match the archive" compares PRIVATE documents
# with their registered hashes. That authenticates evidence, not code, so it
# lives in the private archive (tests/test_design_input_authenticity.py). Here the
# same comparison runs against the synthetic archive and injected constants.

case("INJECT the design gate and the receipt writer register the SAME private "
     "constants (snapshot taken before injection)",
     lambda: REGISTERED_DESIGN["derivation_record_sha256"]
             == REGISTERED_RECEIPT["derivation_record_sha256"] == DERIVATION_SHA
             and REGISTERED_DESIGN["amendment_3_sha256"]
             == REGISTERED_RECEIPT["amendment_3_sha256"] == AMEND3_SHA)
case("INJECT the synthetic inputs can never hash to the registered private constants",
     lambda: SYN_EXPECTED["derivation_record_sha256"] != DERIVATION_SHA
             and SYN_EXPECTED["amendment_3_sha256"] != AMEND3_SHA)
case("INJECT only the two private-document constants are replaced",
     lambda: {k for k in REGISTERED_DESIGN if CPD.EXPECTED[k] != REGISTERED_DESIGN[k]}
             == {"derivation_record_sha256", "amendment_3_sha256"}
             and CPRCPT.EXPECTED_PROFILE_SHA == PROFILE_SHA
             and CPRCPT.EXPECTED_SOURCE_SHA == SOURCE_SHA
             and CPRCPT.EXPECTED_PROMPT_SHA == PROMPT_SHA)
case("DESIGN the synthetic design inputs satisfy the constants (positive control)",
     lambda: CPRCPT.check_design_constants(CPRCPT.design_identities()) == [])

for _k, _label in [("corrected_profile_sha256", "profile"),
                   ("source_production_profile_sha256", "source profile"),
                   ("derivation_record_sha256", "derivation record"),
                   ("amendment_3_sha256", "amendment 3")]:
    # Exactly one drift, naming exactly the mutated key: without a clean
    # baseline, "some drift was reported" passes whatever is mutated.
    case(f"DESIGN {_label} drift is detected",
         (lambda k=_k: (lambda d: len(d) == 1 and d[0].startswith(f"DESIGN_DRIFT: {k} "))(
             CPRCPT.check_design_constants({**CPRCPT.design_identities(), k: "f" * 64}))))

case("RUNTIME the pinned set is exactly the seven executable components",
     lambda: set(CPR.PINNED) == {
         "eval/run_corrected_preflight_v2.sh", "eval/corrected_preflight_v2_contract.py",
         "eval/corrected_preflight_v2_receipt.py", "eval/corrected_preflight_v2_gate.py",
         "eval/corrected_preflight_v2_runtime.py", "eval/corrected_preflight_v2_design.py",
         "eval/corrected_preflight_v2_evidence.py"})
case("RUNTIME the live lock matches the live files", lambda: CPR.verify()[0] == [])
case("RUNTIME it pins itself", lambda: "eval/corrected_preflight_v2_runtime.py" in CPR.PINNED)


def _runtime_drift(rel) -> bool:
    with tempfile.TemporaryDirectory() as td:
        lp = pathlib.Path(td) / "l.json"
        obs = CPR.observed(); obs[rel] = "f" * 64
        lp.write_text(json.dumps({"runtime_identity": obs}))
        return any(x.startswith("CPF2_RUNTIME_SHA") for x in CPR.verify(lp)[0])


for _r in sorted(CPR.PINNED):
    case(f"RUNTIME drift in {_r.split('/')[-1]} is VOID", (lambda r=_r: _runtime_drift(r)))

case("RUNTIME the production runtime lock is untouched by this feature",
     lambda: set(json.loads((REPO / "eval" / "probe_bases.lock.json").read_text())
                 ["runtime_identity"]).isdisjoint({p.split("/")[-1] for p in CPR.PINNED}))
case("RUNTIME the production contract's expected reads are unchanged",
     lambda: probe_contract.EXPECTED_READS == ["scripts/R/03_analyze.R",
                                               ".claude/rules/quality-gates.md"])


# ---------- machine-state invariants: DELIBERATELY NOT IN THIS SUITE ----------
#
# Four cases used to live here, asserting things about this machine:
#
#   REAL both the old and new X1 gates are LOCKED during preparation
#   REAL no corrected receipt exists anywhere on disk
#   REAL no original PASS receipt was created
#   PROFILE it is byte-identical to the archived design input
#
# All four have been MOVED to the private archive's historical-revalidation
# test, for three reasons:
#
#   1. They made this public template depend on a sibling private archive, on
#      /tmp/eval-probes-2026-08-27, and on machine-specific local state. A clean
#      forker has none of those, so the suite could not pass for them.
#   2. They encoded a moment in time as a permanent invariant. "No corrected
#      receipt exists" was true during preparation and false the instant the
#      preflight passed; it then failed for being correct.
#   3. The gate-state case silently asserted the opposite of the truth. It
#      passed the corrected gate an ancestor directory whose unrelated
#      exploratory descendants locked it, so it reported LOCKED regardless of
#      the real gate state -- which was OPEN.
#
# This suite therefore asserts only what is true of the CODE, using synthetic
# fixtures. Whether a particular receipt exists, and whether a particular gate
# is currently open, are facts about a machine and belong with the evidence.


# =============================================================================
# Corrections: duplicate laundering, forged sets, two-worktree gate,
#              verifier-faithful projection, pre-claim design gate
# =============================================================================

import corrected_preflight_v2_design as CPD      # noqa: E402
import corrected_preflight_v2_evidence as EV     # noqa: E402


def _fixture_log(tmp, non_rule=True, rules=None):
    """A real-style log: 5 startup rules + CLAUDE.md + 8 R-trigger rules."""
    wt = tmp / "wt"
    (wt / ".claude" / "rules").mkdir(parents=True, exist_ok=True)
    (wt / "scripts" / "R").mkdir(parents=True, exist_ok=True)
    (wt / "scripts" / "R" / "03_analyze.R").write_text("#\n")
    (wt / "CLAUDE.md").write_text("#\n")
    rules = EIGHT if rules is None else rules
    for r in STARTUP + rules:
        (wt / ".claude" / "rules" / f"{r}.md").write_text("#\n")
    rows = [{"file_path": str(wt / ".claude/rules" / f"{r}.md"),
             "load_reason": "session_start"} for r in STARTUP]
    if non_rule:
        rows.append({"file_path": str(wt / "CLAUDE.md"), "load_reason": "session_start"})
    rows += [{"file_path": str(wt / ".claude/rules" / f"{r}.md"),
              "load_reason": "path_glob_match",
              "trigger_file_path": str(wt / "scripts/R/03_analyze.R")} for r in rules]
    log = tmp / "l.jsonl"
    log.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return log, wt


def _evidence_counts() -> tuple:
    with tempfile.TemporaryDirectory() as td:
        log, wt = _fixture_log(pathlib.Path(td))
        d = EV.derive(log, wt)
        return (d["event_count"], len(d["startup"]),
                len(d["lazy_by_trigger"]["scripts/R/03_analyze.R"]),
                d["non_rule_event_count"])


case("EVIDENCE a real-style 14-event log yields 5 startup / 8 R / 1 non-rule",
     lambda: _evidence_counts() == (14, 5, 8, 1))
case("EVIDENCE CLAUDE.md is a non-rule event, never a startup rule",
     lambda: "CLAUDE.md" not in EV.derive(*_fixture_log(
         pathlib.Path(tempfile.mkdtemp())))["startup"])
case("EVIDENCE the runner no longer uses a bespoke projection",
     lambda: "corrected_preflight_v2_evidence.py" in CODE
             and "collections.defaultdict" not in SRC)


# ---------- duplicate / alias laundering -------------------------------------

def _tamper(mutate) -> bool:
    """Build a real PASS receipt, mutate it, and require BOTH the receipt
    verifier and the gate to reject."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        rp = res / CPRCPT.RECEIPT_NAME
        if not rp.is_file() or CPRCPT.verify_receipt(rp, wt):
            return False
        mutate(rp, res, wt)
        return bool(CPRCPT.verify_receipt(rp, wt)) and bool(
            _receipt_side(CPGATE.check("x1-baseline", wt, wt, res)))


def _dup_entry(rp, res, wt):
    d = json.loads(rp.read_text())
    d["attempts"] = [d["attempts"][0], d["attempts"][0]]
    rp.write_bytes(CPRCPT.canonical_dump(d))


case("DUP the same attempt duplicated twice is REJECTED by receipt AND gate",
     lambda: _tamper(_dup_entry))


def _alias_symlink(rp, res, wt):
    (res / "attempt-002").rename(res / "real-002")
    (res / "attempt-002").symlink_to(res / "attempt-001")
    d = json.loads(rp.read_text())
    d["attempts"][1]["attempt_manifest_sha256"] = d["attempts"][0]["attempt_manifest_sha256"]
    rp.write_bytes(CPRCPT.canonical_dump(d))


case("DUP a symlink alias to attempt-001 is REJECTED", lambda: _tamper(_alias_symlink))


def _forge(rp, res, wt):
    d = json.loads(rp.read_text())
    d["attempts"][0]["observed_sets"] = {"startup": ["FORGED"], "lazy_by_trigger": {}}
    rp.write_bytes(CPRCPT.canonical_dump(d))


case("FORGE forged observed_sets is REJECTED (re-derived from the raw log)",
     lambda: _tamper(_forge))


def _remanifest(res, name):
    CPRCPT.write_manifest(res / name)


def _tamper_and_remanifest(name, edit) -> bool:
    """Mutate an attempt artifact AND regenerate its manifest and receipt hashes,
    so only a semantic re-derivation can catch it."""
    def m(rp, res, wt):
        edit(res / name)
        _remanifest(res, name)
        d = json.loads(rp.read_text())
        for e in d["attempts"]:
            if e["attempt"] == name:
                e["attempt_manifest_sha256"] = hashlib.sha256(
                    (res / name / CPRCPT.MANIFEST_NAME).read_bytes()).hexdigest()
                e["verifier_evidence_sha256"] = hashlib.sha256(
                    (res / name / "verifier-output.txt").read_bytes()).hexdigest()
                e["instructions_loaded_sha256"] = hashlib.sha256(
                    (res / name / "instructions-loaded.jsonl").read_bytes()).hexdigest()
        rp.write_bytes(CPRCPT.canonical_dump(d))
    return _tamper(m)


case("TAMPER observed-sets.json edited + manifest regenerated is REJECTED",
     lambda: _tamper_and_remanifest("attempt-001", lambda a: (a / "observed-sets.json")
                                    .write_text('{"startup":["X"],"lazy_by_trigger":{},'
                                                '"non_rule_event_count":0,"event_count":1}')))
case("TAMPER VERDICT changed to FAIL + manifest regenerated is REJECTED",
     lambda: _tamper_and_remanifest("attempt-002", lambda a: (a / "VERDICT.txt").write_text("FAIL\n")))
case("TAMPER execution-contract changed to Void + manifest regenerated is REJECTED",
     lambda: _tamper_and_remanifest("attempt-001", lambda a: (a / "execution-contract.json")
                                    .write_text('{"void":true,"reasons":["X"],"facts":{}}')))
case("TAMPER verifier evidence changed to exit 1 + manifest regenerated is REJECTED",
     lambda: _tamper_and_remanifest("attempt-002", lambda a: (a / "verifier-output.txt")
                                    .write_text("check-instructions-loaded: 1 failure(s)\nverifier exit=1\n")))


# ---------- the writer cannot be talked into minting -------------------------

def _direct_write(mutate, judge, attempts=("attempt-001", "attempt-002")) -> bool:
    """Invoke the receipt writer CLI directly, with the synthetic design constants
    and the fixture's lock and pin injected. Without that, the CLI refuses on
    design drift or on the canonical lock whatever the attempts contain, and a
    tampering case would pass without testing the tampering. `judge` runs while
    the temporary results still exist."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        (res / CPRCPT.RECEIPT_NAME).unlink()
        mutate(res)
        out = res / CPRCPT.RECEIPT_NAME
        r = injected_cli(tmp, "corrected_preflight_v2_receipt.py", "write",
                         "--attempts", *[str(res / a) for a in attempts],
                         "--worktree", str(wt), "--out", str(out))
        return judge(r, out)


def _direct_write_refused(mutate, attempts=("attempt-001", "attempt-002")) -> bool:
    return _direct_write(mutate, lambda r, out: (
        r.returncode != 0 and not out.exists()
        and "DESIGN_" not in (r.stdout + r.stderr)), attempts)


def _direct_write_mints() -> bool:
    return _direct_write(lambda res: None, lambda r, out: (
        r.returncode == 0 and out.is_file()
        and CPRCPT.verify_receipt(out, out.parent.parent / "production") == []))


case("WRITER the direct CLI mints from two untampered PASS attempts (positive "
     "control: the refusals below are caused by the tampering)", _direct_write_mints)


def _make_fail(a):
    (a / "VERDICT.txt").write_text("FAIL\n")
    (a / "verifier-output.txt").write_text("check-instructions-loaded: 1 failure(s)\nverifier exit=1\n")
    log = a / "instructions-loaded.jsonl"
    rows = [json.loads(l) for l in log.read_text().splitlines() if l.strip()]
    rows = [r for r in rows if not r["file_path"].endswith("quality-gates.md")]
    log.write_text("".join(json.dumps(r) + "\n" for r in rows))


case("WRITER two FAIL attempts cannot mint a receipt",
     lambda: _direct_write_refused(lambda res: [_make_fail(res / n) for n in
                                                ("attempt-001", "attempt-002")]))
case("WRITER one PASS plus one FAIL cannot mint a receipt",
     lambda: _direct_write_refused(lambda res: _make_fail(res / "attempt-002")))
case("WRITER the same directory passed twice cannot mint a receipt",
     lambda: _direct_write_refused(lambda res: None,
                                   attempts=("attempt-001", "attempt-001")))


def _synthetic_receipt_cannot_open_production_gate() -> bool:
    """The production gate CLI gets no bootstrap: it re-derives the REGISTERED
    constants, so a receipt minted under synthetic ones is refused on design
    drift whatever else is true."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        env = {k: v for k, v in os.environ.items() if k not in OVERRIDES}
        env.pop("PROBE_TEST_MODE", None)
        r = subprocess.run(
            [sys.executable, str(REPO / "eval" / "corrected_preflight_v2_gate.py"), "check",
             "--arm", "x1-baseline", "--preflight-worktree", str(wt),
             "--arm-worktree", str(wt), "--results", str(res)],
            capture_output=True, text=True, env=env)
        return r.returncode == VOID and "DESIGN_DRIFT" in r.stdout


case("INJECT a receipt minted under synthetic constants cannot open the "
     "uninjected production gate CLI", _synthetic_receipt_cannot_open_production_gate)


# ---------- nested schema ------------------------------------------------------

def _edit_attempt(fn):
    def m(rp, res, wt):
        d = json.loads(rp.read_text()); fn(d["attempts"][0])
        rp.write_bytes(CPRCPT.canonical_dump(d))
    return m


case("SCHEMA a missing nested field is REJECTED",
     lambda: _tamper(_edit_attempt(lambda a: a.pop("verifier_evidence_sha256"))))
case("SCHEMA an extra nested field is REJECTED",
     lambda: _tamper(_edit_attempt(lambda a: a.update({"bonus": 1}))))
case("SCHEMA a null artifact hash is REJECTED",
     lambda: _tamper(_edit_attempt(lambda a: a.update({"instructions_loaded_sha256": None}))))
case("SCHEMA a duplicate manifest hash across entries is REJECTED",
     lambda: _tamper(lambda rp, res, wt: (lambda d: (
         d["attempts"][1].__setitem__("attempt_manifest_sha256",
                                      d["attempts"][0]["attempt_manifest_sha256"]),
         rp.write_bytes(CPRCPT.canonical_dump(d))))(json.loads(rp.read_text()))))
case("SCHEMA noncanonical attempt ordering is REJECTED",
     lambda: _tamper(lambda rp, res, wt: (lambda d: (
         d.__setitem__("attempts", list(reversed(d["attempts"]))),
         rp.write_bytes(CPRCPT.canonical_dump(d))))(json.loads(rp.read_text()))))

for _bad in (False, None, 0, "true"):
    case(f"SCHEMA confirmatory_preflight={_bad!r} is REJECTED",
         (lambda b=_bad: _tamper(lambda rp, res, wt: (lambda d: (
             d.__setitem__("confirmatory_preflight", b),
             rp.write_bytes(CPRCPT.canonical_dump(d))))(json.loads(rp.read_text())))))


# ---------- gate: two worktrees, exactly one receipt --------------------------

def _arm_worktrees(tmp):
    """A production preflight base plus a DISTINCT arm checkout."""
    res, prod = _built(tmp)
    arm = tmp / "base" / "arm"
    shutil.copytree(prod, arm, symlinks=True)
    subprocess.run(["git", "-C", str(arm), "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-q", "--allow-empty", "-m", "arm differs"], check=True)
    return res, prod, arm


def _gate_two_worktrees() -> bool:
    """The receipt is checked against the preflight base; the arm is checked
    against its own inputs. A different arm commit must not be RECEIPT_STALE."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        res, prod, arm = _arm_worktrees(tmp)
        assert subprocess.run(["git", "-C", str(prod), "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout != \
               subprocess.run(["git", "-C", str(arm), "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout
        reasons = CPGATE.check("x1-treatment", prod, arm, res)
        # the arm's inputs are not registered in this synthetic lock, so ARM_INPUTS
        # is expected -- but RECEIPT_STALE on the commit must NOT appear.
        return not any("RECEIPT_STALE: worktree_commit" in r for r in reasons)


case("GATE a distinct arm commit is never compared to the receipt's commit",
     _gate_two_worktrees)


def _gate_receipt_side_ok() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        res, prod, arm = _arm_worktrees(tmp)
        for a in ("x1-baseline", "x1-treatment"):
            rs = CPGATE.check(a, prod, arm, res)
            if any(r.startswith(CPRCPT.RECEIPT_NAME) for r in rs):
                return False        # the receipt side must be clean for both arms
        return True


case("GATE one valid receipt satisfies the receipt side for BOTH arms",
     _gate_receipt_side_ok)


def _gate_invalid_arm() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        res, prod, arm = _arm_worktrees(tmp)
        (arm / "dirt.txt").write_text("x\n")
        return any(r.startswith("ARM_INPUTS") for r in
                   CPGATE.check("x1-treatment", prod, arm, res))


case("GATE an invalid arm checkout stays LOCKED", _gate_invalid_arm)


def _gate_two_receipts() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        (res / "second").mkdir()
        (res / "second" / CPRCPT.RECEIPT_NAME).write_text("{not json")
        return any(r.startswith("MULTIPLE_RECEIPTS")
                   for r in CPGATE.check("x1-baseline", wt, wt, res))


case("GATE one valid plus one malformed receipt LOCKS the gate", _gate_two_receipts)


# ---------- pre-claim design gate ---------------------------------------------

# "DESIGN the live design identities match the registered constants" runs the
# design gate against the REAL archive: evidence authentication, so it lives in
# the private archive. Its generic half -- the gate verifies a complete archive
# clean and refuses an absent or altered one -- is exercised below on synthetic
# archives.

case("DESIGN the runner verifies design identity BEFORE the claim",
     lambda: CODE.index("corrected_preflight_v2_design.py")
             < CODE.index('mkdir "$RESULTS/$CLAIM_NAME"'))
case("DESIGN the runner re-verifies after each call and before the receipt",
     lambda: CODE.count("corrected_preflight_v2_design.py") >= 3)


def _fixture_repo(tmp: pathlib.Path) -> pathlib.Path:
    """A disposable copy of everything the runner reads or hashes (eval/ and
    scripts/). The runner's profile path is a constant under its own checkout, so
    drifting a copy is the only way to drift it without touching a registered
    file -- and a copy needs no restore step that an interruption could skip."""
    repo = tmp / "fixture-repo"
    for d in ("eval", "scripts"):
        shutil.copytree(REPO / d, repo / d, symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__"))
    return repo


def _design_drift_refused() -> bool:
    """Corrected-profile drift must Refuse before the claim: zero calls, no
    claim, and the refusal names that drift and nothing else."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        e = _env(tmp)
        repo = _fixture_repo(tmp)
        install_python_shim(tmp / "bin", _cfg(tmp / "inject-fixture-repo.json",
                                              eval_dir=repo / "eval"))
        design = [str(tmp / "bin" / "python3"),
                  str(repo / "eval" / "corrected_preflight_v2_design.py"), "verify"]
        control = subprocess.run(design, capture_output=True, text=True, env=e)
        profile = repo / "eval" / "profiles" / "corrected-preflight-v2.json"
        profile.write_bytes(profile.read_bytes() + b"\n# drift\n")   # the COPY only
        r = subprocess.run(["bash", str(repo / "eval" / "run_corrected_preflight_v2.sh")],
                           capture_output=True, text=True, env=e, cwd=str(tmp))
        return (control.returncode == 0                  # the copy was clean before
                and r.returncode == REFUSED and not _atts(tmp)
                and not (_res(tmp) / "CPF2-CLAIMED").exists()
                and "DESIGN_DRIFT: corrected_profile_sha256" in r.stdout
                and "DESIGN_ARCHIVE_UNAVAILABLE" not in r.stdout
                and "derivation_record" not in r.stdout
                and "amendment_3" not in r.stdout
                and hashlib.sha256(PROFILE.read_bytes()).hexdigest() == PROFILE_SHA)


case("DESIGN corrected-profile drift before the claim is REFUSED, zero calls "
     "(drift applied to a disposable fixture repo, never the registered profile)",
     _design_drift_refused)
def _design_reasons_on(make) -> list[str]:
    """Run corrected_preflight_v2_design.verify() against a SYNTHETIC archive,
    under the injected constants. No private document is needed: what needs
    testing is that a complete archive verifies clean and that an absent or
    altered design input is refused, with the right reason."""
    import corrected_preflight_v2_design as D
    with tempfile.TemporaryDirectory() as d:
        fake = pathlib.Path(d)
        make(fake)
        env_backup = dict(os.environ)
        os.environ["CLAUDE_AUDIT_ARCHIVE"] = str(fake)
        os.environ["PROBE_TEST_MODE"] = D.TEST_MODE_TOKEN
        try:
            reasons, _ = D.verify()
            return reasons
        finally:
            os.environ.clear()
            os.environ.update(env_backup)


def _design_with_synthetic_archive(make, want: set[str]) -> bool:
    """Refused, and ONLY for the expected reason classes."""
    reasons = _design_reasons_on(make)
    return bool(reasons) and {r.split(":")[0] for r in reasons} == want


def _mk_empty(root: pathlib.Path) -> None:
    """Nothing at all: every required design input is absent."""


def _mk_wrong_bytes(root: pathlib.Path) -> None:
    """Every required input present, none matching its registered hash."""
    p = root / "design-inputs/corrected-preflight-v2"
    p.mkdir(parents=True)
    (p / "corrected-preflight-v2.profile.json").write_text("{}\n")
    (p / "derivation.json").write_text("{}\n")
    a = root / "prereg/amendments"
    a.mkdir(parents=True)
    (a / "2026-08-28_execution-amendment-3-corrected-preflight-v2-profile.md").write_text("x\n")


case("DESIGN a complete synthetic archive verifies clean (positive control)",
     lambda: _design_reasons_on(write_synthetic_archive) == [])
case("DESIGN an ABSENT required design input is refused (synthetic archive)",
     lambda: _design_with_synthetic_archive(
         _mk_empty, {"DESIGN_ARCHIVE_UNAVAILABLE", "DESIGN_DRIFT"}))
case("DESIGN a design input with the WRONG BYTES is refused (synthetic archive)",
     lambda: _design_with_synthetic_archive(
         _mk_wrong_bytes, {"DESIGN_DRIFT", "DESIGN_PARITY"}))


def _one_input_absent(key: str):
    def make(root: pathlib.Path) -> None:
        write_synthetic_archive(root); (root / REL[key]).unlink()
    return make


for _key in ("design_input", "derivation_record", "amendment_3"):
    case(f"DESIGN only the {_key} absent is refused, naming it (synthetic archive)",
         (lambda k=_key: any(r.startswith(f"DESIGN_ARCHIVE_UNAVAILABLE: {k} ")
                             for r in _design_reasons_on(_one_input_absent(k)))))


def _archive_override_refused() -> bool:
    env = {k: v for k, v in os.environ.items() if k not in OVERRIDES}
    env.pop("PROBE_TEST_MODE", None)
    env["CLAUDE_AUDIT_ARCHIVE"] = "/tmp/forged-archive"
    env[TOKEN_VAR] = SENTINEL
    r = subprocess.run(["bash", str(RUNNER)], capture_output=True, text=True, env=env)
    return r.returncode == REFUSED


case("DESIGN CLAUDE_AUDIT_ARCHIVE set in a live run is REFUSED",
     _archive_override_refused)
case("DESIGN archive_root() refuses the override outside test mode",
     lambda: (lambda: (os.environ.__setitem__("CLAUDE_AUDIT_ARCHIVE", "/tmp/x"),
                       os.environ.pop("PROBE_TEST_MODE", None),
                       _raises_systemexit(CPD.archive_root),
                       os.environ.pop("CLAUDE_AUDIT_ARCHIVE", None))[2])())


def _raises_systemexit(fn) -> bool:
    try:
        fn(); return False
    except SystemExit:
        return True


# =============================================================================
# Inventory, canonical worktree validation, non-redirectable lock, deep semantics
# =============================================================================

def _inv(mutate) -> bool:
    """A results-root mutation must be rejected by BOTH receipt and gate."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        rp = res / CPRCPT.RECEIPT_NAME
        if CPRCPT.verify_receipt(rp, wt):
            return False
        mutate(res)
        return bool(CPRCPT.verify_receipt(rp, wt)) and bool(
            _receipt_side(CPGATE.check("x1-baseline", wt, wt, res)))


case("INV an extra attempt-003 directory after receipt creation is REJECTED",
     lambda: _inv(lambda res: ((res / "attempt-003").mkdir(),
                               (res / "attempt-003" / "x.txt").write_text("x\n"))))
case("INV an extra attempt-prefixed regular FILE is REJECTED",
     lambda: _inv(lambda res: (res / "attempt-003").write_text("not a dir\n")))
case("INV an extra attempt-prefixed SYMLINK is REJECTED",
     lambda: _inv(lambda res: (res / "attempt-003").symlink_to(res / "attempt-001")))
case("INV a missing attempt-002 is REJECTED",
     lambda: _inv(lambda res: shutil.rmtree(res / "attempt-002")))


def _writer_refuses_third() -> bool:
    """The writer refuses BEFORE minting if a third attempt already exists."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        (res / CPRCPT.RECEIPT_NAME).unlink()
        (res / "attempt-003").mkdir()
        try:
            CPRCPT.write_receipt([res / "attempt-001", res / "attempt-002"], wt,
                                 res / CPRCPT.RECEIPT_NAME)
            return False
        except SystemExit as e:
            return "INVENTORY" in str(e) and not (res / CPRCPT.RECEIPT_NAME).exists()


case("INV the writer refuses to mint when a third attempt already exists",
     _writer_refuses_third)


# ---------- canonical production worktree validation -------------------------

def _preflight(mutate) -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        if CPRCPT.verify_receipt(res / CPRCPT.RECEIPT_NAME, wt):
            return False
        mutate(wt)
        rejected = bool(CPRCPT.verify_receipt(res / CPRCPT.RECEIPT_NAME, wt))
        gated = any(r.startswith("PREFLIGHT_") or "INPUTS" in r
                    for r in CPGATE.check("x1-baseline", wt, wt, res))
        return rejected and gated


case("PREFLIGHT a dirty/untracked production checkout is REJECTED",
     lambda: _preflight(lambda wt: (wt / "dirt.txt").write_text("d\n")))
case("PREFLIGHT a wrong production HEAD is REJECTED",
     lambda: _preflight(lambda wt: subprocess.run(
         ["git", "-C", str(wt), "-c", "user.email=t@t", "-c", "user.name=t",
          "commit", "-q", "--allow-empty", "-m", "moved"], check=True)))
case("PREFLIGHT modified production settings are REJECTED",
     lambda: _preflight(lambda wt: (wt / ".claude" / "settings.json").write_text("{}\n")))
case("PREFLIGHT missing production settings are REJECTED",
     lambda: _preflight(lambda wt: (wt / ".claude" / "settings.json").unlink()))


# ---------- the canonical lock is not redirectable ---------------------------

def _forged_env_lock_ignored() -> bool:
    """A forged PROBE_LOCK in the environment must not reach probe_gate."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        forged = tmp / "forged.json"
        forged.write_text(json.dumps({"bases": {}, "profiles": {}}))
        keep = os.environ.get("PROBE_LOCK")
        os.environ["PROBE_LOCK"] = str(forged)
        os.environ["PROBE_TEST_MODE"] = TEST_MODE
        try:
            env = CPRCPT.sanitized_env()
        finally:
            if keep is None: os.environ.pop("PROBE_LOCK", None)
            else: os.environ["PROBE_LOCK"] = keep
        return ("PROBE_TEST_MODE" not in env
                and env.get("PROBE_LOCK") in (None, CPRCPT._TEST_LOCK_OVERRIDE))


case("LOCK a forged PROBE_LOCK is stripped from canonical validation",
     _forged_env_lock_ignored)
case("LOCK PROBE_TEST_MODE never survives into canonical validation",
     lambda: not any(k.startswith(("PROBE_", "CPF2_")) or k == "CLAUDE_AUDIT_ARCHIVE"
                     for k in CPRCPT.sanitized_env()
                     if k != "PROBE_LOCK" or CPRCPT._TEST_LOCK_OVERRIDE is None))
case("LOCK the seam is module-internal, not a CLI flag or env var",
     lambda: "_TEST_LOCK_OVERRIDE" in (REPO / "eval" / "corrected_preflight_v2_receipt.py").read_text()
             and "--lock-override" not in (REPO / "eval" / "corrected_preflight_v2_gate.py").read_text()
             and "TEST_LOCK_OVERRIDE" not in (REPO / "eval" / "run_corrected_preflight_v2.sh").read_text())


# ---------- deep semantic attempt validation ---------------------------------

def _deep(name, edit) -> bool:
    """Tamper, regenerate the manifest and receipt hashes, require rejection."""
    def m(rp, res, wt):
        edit(res / name)
        CPRCPT.write_manifest(res / name)
        d = json.loads(rp.read_text())
        for e in d["attempts"]:
            if e["attempt"] == name:
                for key, rel in (("attempt_manifest_sha256", CPRCPT.MANIFEST_NAME),
                                 ("instructions_loaded_sha256", "instructions-loaded.jsonl"),
                                 ("verifier_evidence_sha256", "verifier-output.txt")):
                    e[key] = hashlib.sha256((res / name / rel).read_bytes()).hexdigest()
        rp.write_bytes(CPRCPT.canonical_dump(d))
    return _tamper(m)


case("DEEP tampered immutable-inputs.json + regenerated manifest is REJECTED",
     lambda: _deep("attempt-001", lambda a: (a / "immutable-inputs.json")
                   .write_text('{"void":true,"reasons":["x"],"observed":{}}')))
case("DEEP tampered immutable-inputs-after.json is REJECTED",
     lambda: _deep("attempt-002", lambda a: (a / "immutable-inputs-after.json")
                   .write_text('{"void":true,"reasons":["x"],"observed":{}}')))
case("DEEP a nonempty git-status.before is REJECTED",
     lambda: _deep("attempt-001", lambda a: (a / "git-status.before").write_text("?? x\n")))
case("DEEP a nonempty git-status.after is REJECTED",
     lambda: _deep("attempt-002", lambda a: (a / "git-status.after").write_text("?? x\n")))
case("DEEP tampered execution identity is REJECTED",
     lambda: _deep("attempt-001", lambda a: (a / "execution-identity.txt")
                   .write_text("claude_version_before=0.0.0\nclaude_version_after=0.0.0\n"
                               "claude_sha256_before=" + "f"*64 + "\n"
                               "claude_sha256_after=" + "f"*64 + "\n")))
case("DEEP VERDICT.txt without the exact trailing newline is REJECTED",
     lambda: _deep("attempt-002", lambda a: (a / "VERDICT.txt").write_text("PASS")))


def _contract_facts_contradict() -> bool:
    def edit(a):
        d = json.loads((a / "execution-contract.json").read_text())
        d["facts"]["reads"] = ["scripts/R/03_analyze.R", "CLAUDE.md"]
        (a / "execution-contract.json").write_text(json.dumps(d))
    return _deep("attempt-001", edit)


case("DEEP stored contract FACTS contradicting re-derivation is REJECTED",
     _contract_facts_contradict)


# ---------- claim, marker, schema --------------------------------------------

case("MARKER a missing claim directory REJECTS at gate use",
     lambda: _inv(lambda res: shutil.rmtree(res / CPRCPT.CLAIM_NAME)))
case("MARKER a missing PREFLIGHT-COMPLETE REJECTS",
     lambda: _inv(lambda res: (res / CPRCPT.COMPLETE_MARKER).unlink()))
case("MARKER an altered PREFLIGHT-COMPLETE REJECTS",
     lambda: _inv(lambda res: (res / CPRCPT.COMPLETE_MARKER).write_text("nope\n")))

case("SCHEMA an altered receipt note is REJECTED",
     lambda: _tamper(lambda rp, res, wt: (lambda d: (
         d.__setitem__("note", "harmless looking text"),
         rp.write_bytes(CPRCPT.canonical_dump(d))))(json.loads(rp.read_text()))))
case("SCHEMA a non-hex 64-character hash is REJECTED",
     lambda: _tamper(lambda rp, res, wt: (lambda d: (
         d.__setitem__("prompt_sha256", "Z" * 64),
         rp.write_bytes(CPRCPT.canonical_dump(d))))(json.loads(rp.read_text()))))
case("SCHEMA an uppercase-hex hash is REJECTED",
     lambda: _tamper(lambda rp, res, wt: (lambda d: (
         d.__setitem__("prompt_sha256", d["prompt_sha256"].upper()),
         rp.write_bytes(CPRCPT.canonical_dump(d))))(json.loads(rp.read_text()))))


def _malformed_manifest_controlled() -> bool:
    """A malformed manifest returns a controlled rejection, never a traceback."""
    with tempfile.TemporaryDirectory() as td:
        a = pathlib.Path(td) / "attempt-001"; a.mkdir()
        (a / "x.txt").write_text("x\n")
        CPRCPT.write_manifest(a)
        for bad in ('{"entries": "not a list"}', '{"entries": [1, 2, 3]}',
                    '{"entries": [{"path": 1, "bytes": "x", "sha256": null}]}', '[]'):
            (a / CPRCPT.MANIFEST_NAME).write_text(bad)
            try:
                out = CPRCPT.verify_manifest(a)
            except Exception:
                return False
            if not out or not any(x.startswith("MANIFEST_") for x in out):
                return False
        return True


case("SCHEMA a malformed manifest returns a controlled rejection, not a traceback",
     _malformed_manifest_controlled)


# ---------- positive controls -------------------------------------------------

def _both_arms_receipt_side_only() -> bool:
    """RECEIPT-SIDE ONLY -- deliberately not labelled a positive gate control.

    It filters out ARM_/PREFLIGHT_ reasons, so it cannot establish that the gate
    OPENS. The real positive control is `_full_gate_open`, which requires an
    empty reason list.
    """
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        res, prod = _built(tmp)
        arm = tmp / "base" / "arm"
        shutil.copytree(prod, arm, symlinks=True)
        subprocess.run(["git", "-C", str(arm), "-c", "user.email=t@t", "-c",
                        "user.name=t", "commit", "-q", "--allow-empty", "-m", "arm"],
                       check=True)
        prod_head = subprocess.run(["git", "-C", str(prod), "rev-parse", "HEAD"],
                                   capture_output=True, text=True).stdout.strip()
        arm_head = subprocess.run(["git", "-C", str(arm), "rev-parse", "HEAD"],
                                  capture_output=True, text=True).stdout.strip()
        if prod_head == arm_head:
            return False
        for a in ("x1-baseline", "x1-treatment"):
            rs = CPGATE.check(a, prod, arm, res)
            if any(r.startswith(CPRCPT.RECEIPT_NAME) for r in rs):
                return False                       # receipt side must be clean
            if any("RECEIPT_STALE: worktree_commit" in r for r in rs):
                return False                       # arm commit never compared
        return True


case("RECEIPT-SIDE one receipt serves both arms and the arm commit is never "
     "compared to the receipt's production commit (NOT a full gate check)",
     _both_arms_receipt_side_only)


# =============================================================================
# Exact stored-record comparison, post-loop Void recording, and a REAL positive
# gate control that requires an empty reason list.
# =============================================================================

NINE = ["CLAUDE.md", "MEMORY.md", "README.md", "CHANGELOG.md", ".gitignore",
        ".claude/**", "quality_reports/**", "templates/**", "guide/**"]


def _remanifest_and_rebind(res, name, rp):
    CPRCPT.write_manifest(res / name)
    d = json.loads(rp.read_text())
    for e in d["attempts"]:
        if e["attempt"] == name:
            for k, rel in (("attempt_manifest_sha256", CPRCPT.MANIFEST_NAME),
                           ("instructions_loaded_sha256", "instructions-loaded.jsonl"),
                           ("verifier_evidence_sha256", "verifier-output.txt")):
                e[k] = hashlib.sha256((res / name / rel).read_bytes()).hexdigest()
    rp.write_bytes(CPRCPT.canonical_dump(d))


def _stored(name, artifact, edit) -> bool:
    """Edit a stored artifact, regenerate manifest AND receipt hashes, and
    require rejection by both the receipt verifier and the gate's receipt side."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        rp = res / CPRCPT.RECEIPT_NAME
        if CPRCPT.verify_receipt(rp, wt):
            return False
        f = res / name / artifact
        d = json.loads(f.read_text())
        edit(d)
        f.write_text(json.dumps(d))
        _remanifest_and_rebind(res, name, rp)
        return bool(CPRCPT.verify_receipt(rp, wt)) and bool(
            _receipt_side(CPGATE.check("x1-baseline", wt, wt, res)))


# ---------- 1. immutable-input evidence must equal fresh evidence ------------

case("INPUTS a forged `observed` block is REJECTED (exact record comparison)",
     lambda: _stored("attempt-001", "immutable-inputs.json",
                     lambda d: d.__setitem__("observed", {"FORGED": "contradictory"})))
case("INPUTS a mutated nested observed field is REJECTED",
     lambda: _stored("attempt-002", "immutable-inputs.json",
                     lambda d: d["observed"].__setitem__("worktree_commit", "0" * 40)))
case("INPUTS a missing top-level field is REJECTED",
     lambda: _stored("attempt-001", "immutable-inputs-after.json",
                     lambda d: d.pop("observed")))
case("INPUTS an extra top-level field is REJECTED",
     lambda: _stored("attempt-002", "immutable-inputs-after.json",
                     lambda d: d.__setitem__("bonus", 1)))
case("INPUTS void=0 rather than boolean false is REJECTED",
     lambda: _stored("attempt-001", "immutable-inputs.json",
                     lambda d: d.__setitem__("void", 0)))
case("INPUTS a non-empty reasons list is REJECTED",
     lambda: _stored("attempt-002", "immutable-inputs.json",
                     lambda d: d.__setitem__("reasons", ["x"])))


# ---------- 2. the WHOLE contract object -------------------------------------

case("CONTRACT an extra fact is REJECTED",
     lambda: _stored("attempt-001", "execution-contract.json",
                     lambda d: d["facts"].__setitem__("FORGED_EXTRA_FACT", "x")))
case("CONTRACT a missing fact is REJECTED",
     lambda: _stored("attempt-002", "execution-contract.json",
                     lambda d: d["facts"].pop("final_text")))
case("CONTRACT a changed fact is REJECTED",
     lambda: _stored("attempt-001", "execution-contract.json",
                     lambda d: d["facts"].__setitem__("final_text", "OTHER")))
case("CONTRACT an extra top-level field is REJECTED",
     lambda: _stored("attempt-002", "execution-contract.json",
                     lambda d: d.__setitem__("extra", True)))
case("CONTRACT a wrong reasons TYPE is REJECTED",
     lambda: _stored("attempt-001", "execution-contract.json",
                     lambda d: d.__setitem__("reasons", {})))
case("CONTRACT a wrong facts TYPE is REJECTED",
     lambda: _stored("attempt-002", "execution-contract.json",
                     lambda d: d.__setitem__("facts", [])))
case("CONTRACT void=0 rather than boolean false is REJECTED",
     lambda: _stored("attempt-001", "execution-contract.json",
                     lambda d: d.__setitem__("void", 0)))


# ---------- 3. post-loop Void recording --------------------------------------

def _post_loop_void(break_it) -> bool:
    """Force a specific post-loop failure and check what is recorded."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        e = _env(tmp)
        old = (CPRCPT._TEST_LOCK_OVERRIDE, CPRCPT._TEST_PIN_OVERRIDE)
        CPRCPT._TEST_LOCK_OVERRIDE = CPRCPT._TEST_PIN_OVERRIDE = None
        restore = break_it(e, tmp)
        try:
            r = _run(e, tmp)
        finally:
            if restore: restore()
            CPRCPT._TEST_LOCK_OVERRIDE, CPRCPT._TEST_PIN_OVERRIDE = old
        atts = _atts(tmp)
        tv = _res(tmp) / "TRANCHE-VOID.txt"
        if r.returncode != VOID or len(atts) != 2 or not tv.is_file():
            return False
        text = tv.read_text()
        return (all((a / "VERDICT.txt").read_bytes() == b"PASS\n" for a in atts)
                and "calls_executed: 2" in text
                and "attempts_passed: 2" in text
                and "preflight_verdict: none" in text
                and "receipt_written: no" in text
                and "gate_authorization: none" in text
                and not _receipt(tmp).exists()
                and not (_res(tmp) / CPRCPT.COMPLETE_MARKER).exists())


case("POSTLOOP a receipt refusal records a root TRANCHE-VOID with the call count "
     "and leaves both PASS verdicts intact",
     lambda: _post_loop_void(lambda e, tmp: None))


# Only RECEIPT_REFUSED is DYNAMICALLY reachable under a stub, because minting
# always refuses off the canonical lock and therefore fires first. The earlier
# draft of this case forced a second path by rewriting the REGISTERED profile
# from inside the stub and restoring it afterwards -- an unacceptable pattern in
# a test suite whatever its outcome, since a crash mid-test would leave a
# registered artifact corrupted. The other three post-loop paths are covered
# structurally instead, which is stated rather than dressed up as a dynamic test.

POST_LOOP_VOIDS = ["CPF2_RUNTIME_AT_RECEIPT", "IMMUTABLE_INPUTS_AT_RECEIPT",
                   "DESIGN_AT_RECEIPT", "RECEIPT_REFUSED",
                   "COMPLETE_MARKER_WRITE_FAILED", "COMPLETE_MARKER_CONTENT"]

case("POSTLOOP every post-loop failure path exists and calls die_void",
     lambda: all(f'die_void "{v}' in SRC or f'die_void "{v}:' in SRC
                 for v in POST_LOOP_VOIDS))
case("POSTLOOP die_void records a root TRANCHE-VOID unconditionally",
     lambda: "record_root_void \"$1\"" in SRC
             and SRC.index("record_root_void \"$1\"") > SRC.index("die_void() {")
             and SRC.index("record_root_void \"$1\"") < SRC.index("exit $VOIDC"))
case("POSTLOOP the root record carries reason, phase, calls and attempts",
     lambda: all(k in SRC for k in ("reason: %s", "phase: %s", "calls_executed: %s",
                                    "attempts_passed: %s", "preflight_verdict: none",
                                    "receipt_written: no", "gate_authorization: none")))
case("POSTLOOP the phase is switched to post-loop after the call loop",
     lambda: 'PHASE="post-loop"' in SRC
             and SRC.index('PHASE="post-loop"') > SRC.index('PHASE="call"'))

case("POSTLOOP the halt message no longer claims a Void consumes no call",
     lambda: "does not consume a call" not in SRC
             and "remain recorded" in SRC and "calls_executed" in SRC)
case("POSTLOOP the completion-marker write is itself checked",
     lambda: "COMPLETE_MARKER_WRITE_FAILED" in SRC and "COMPLETE_MARKER_CONTENT" in SRC)
case("POSTLOOP every post-claim Void routes through record_root_void",
     lambda: "record_root_void" in SRC and SRC.count("record_root_void") >= 2)


# ---------- 4. a REAL positive gate control ----------------------------------

def _three_role_fixture(tmp):
    """Production preflight + x1-baseline + x1-treatment, each properly
    registered in one synthetic lock with its own commit and profile, and the
    treatment carrying the exact registered nine-path S6 state.

    The arm checkouts carry the REAL rule files, not stubs: the arm validation
    runs check-rule-scoping, which reads actual `paths:` frontmatter. A stub rule
    with no frontmatter trips S2 for reasons that have nothing to do with the
    gate, so a stub fixture could never produce a genuine OPEN.
    """
    res, prod = _built(tmp)
    import probe_gate
    lock_path = pathlib.Path(CPRCPT._TEST_LOCK_OVERRIDE)
    lock = json.loads(lock_path.read_text())

    arms = {}
    for arm in ("x1-baseline", "x1-treatment"):
        wt = tmp / "base" / arm
        shutil.copytree(prod, wt, symlinks=True)
        real_rules = REPO / ".claude" / "rules"
        for f in (wt / ".claude" / "rules").glob("*.md"):
            src = real_rules / f.name
            if src.is_file():
                f.write_bytes(src.read_bytes())
            else:
                f.unlink()                    # not a real rule; do not invent one
        subprocess.run(["git", "-C", str(wt), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(wt), "-c", "user.email=t@t", "-c",
                        "user.name=t", "commit", "-q", "-m", "real rules"], check=True)
        if arm == "x1-treatment":
            mg = wt / ".claude" / "rules" / "meta-governance.md"
            body = mg.read_text()
            mg.write_text("---\npaths:\n"
                          + "".join(f'  - "{x}"\n' for x in NINE) + "---\n\n" + body)
            subprocess.run(["git", "-C", str(wt), "add", "-A"], check=True,
                           capture_output=True)
        subprocess.run(["git", "-C", str(wt), "-c", "user.email=t@t", "-c",
                        "user.name=t", "commit", "-q", "--allow-empty",
                        "-m", f"{arm} base"], check=True)
        head = subprocess.run(["git", "-C", str(wt), "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        lock["bases"][arm] = {"commit": head}
        lock["profiles"][arm] = hashlib.sha256(
            (REPO / "eval" / "profiles" / f"{arm}.json").read_bytes()).hexdigest()
        arms[arm] = wt
    lock_path.write_text(json.dumps(lock))
    return res, prod, arms


def _full_gate_open() -> bool:
    """THE positive control: the complete reason list must be EMPTY for both
    arms. No filtering."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        res, prod, arms = _three_role_fixture(tmp)
        for arm, wt in arms.items():
            reasons = CPGATE.check(arm, prod, wt, res)
            if reasons:
                print(f"      [{arm}] {reasons}")
                return False
        return True


case("POSITIVE GATE x1-baseline and x1-treatment BOTH return an EMPTY reason "
     "list with properly registered inputs", _full_gate_open)


def _neg(arm, mutate) -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        res, prod, arms = _three_role_fixture(tmp)
        if CPGATE.check(arm, prod, arms[arm], res):
            return False
        mutate(arms[arm], tmp)
        return bool(CPGATE.check(arm, prod, arms[arm], res))


case("NEGATIVE a wrong baseline commit LOCKS",
     lambda: _neg("x1-baseline", lambda wt, tmp: subprocess.run(
         ["git", "-C", str(wt), "-c", "user.email=t@t", "-c", "user.name=t",
          "commit", "-q", "--allow-empty", "-m", "moved"], check=True)))
case("NEGATIVE a wrong treatment commit LOCKS",
     lambda: _neg("x1-treatment", lambda wt, tmp: subprocess.run(
         ["git", "-C", str(wt), "-c", "user.email=t@t", "-c", "user.name=t",
          "commit", "-q", "--allow-empty", "-m", "moved"], check=True)))
case("NEGATIVE a dirty arm checkout LOCKS",
     lambda: _neg("x1-baseline", lambda wt, tmp: (wt / "dirt.txt").write_text("d\n")))


def _missing_treatment_paths() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        res, prod, arms = _three_role_fixture(tmp)
        wt = arms["x1-treatment"]
        if CPGATE.check("x1-treatment", prod, wt, res):
            return False
        mg = wt / ".claude" / "rules" / "meta-governance.md"
        mg.write_text(mg.read_text().replace('  - "guide/**"\n', ""))
        subprocess.run(["git", "-C", str(wt), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(wt), "-c", "user.email=t@t", "-c",
                        "user.name=t", "commit", "-q", "-m", "drop one path"], check=True)
        return bool(CPGATE.check("x1-treatment", prod, wt, res))


case("NEGATIVE a treatment missing one of the nine registered paths LOCKS",
     _missing_treatment_paths)


def _treatment_commit_never_compared() -> bool:
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        res, prod, arms = _three_role_fixture(tmp)
        ph = subprocess.run(["git", "-C", str(prod), "rev-parse", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
        th = subprocess.run(["git", "-C", str(arms["x1-treatment"]), "rev-parse", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
        return ph != th and CPGATE.check("x1-treatment", prod, arms["x1-treatment"], res) == []


case("POSITIVE the treatment commit differs from the production receipt commit "
     "and the gate still opens", _treatment_commit_never_compared)


# =============================================================================
# Recursive structural comparison, and truthful receipt state on Void
# =============================================================================

CS = CPRCPT.compare_structural


# ---------- 1. the comparator itself -----------------------------------------

case("RECURSIVE int 0 vs boolean false is REJECTED at a nested node",
     lambda: any("type is bool" in x for x in
                 CS({"facts": {"child_exit": False}}, {"facts": {"child_exit": 0}})))
case("RECURSIVE boolean false vs int 0 is REJECTED at a nested node",
     lambda: any("type is int" in x for x in
                 CS({"facts": {"watchdog_fired": 0}}, {"facts": {"watchdog_fired": False}})))
case("RECURSIVE int 1 vs boolean true is REJECTED at a nested node",
     lambda: any("type is bool" in x for x in CS({"a": {"b": True}}, {"a": {"b": 1}})))
case("RECURSIVE a nested extra key is REJECTED",
     lambda: CS({"a": {"b": 1, "c": 2}}, {"a": {"b": 1}}) == ["$.a.c: unexpected"])
case("RECURSIVE a nested missing key is REJECTED",
     lambda: CS({"a": {"b": 1}}, {"a": {"b": 1, "c": 2}}) == ["$.a.c: missing"])
case("RECURSIVE a nested list element TYPE change is REJECTED",
     lambda: any("[1]" in x and "type is str" in x for x in CS({"a": [1, "2"]}, {"a": [1, 2]})))
case("RECURSIVE a nested list ORDER change is REJECTED",
     lambda: CS({"a": [2, 1]}, {"a": [1, 2]}) != [])
case("RECURSIVE a nested list LENGTH change is REJECTED",
     lambda: any("length" in x for x in CS({"a": [1]}, {"a": [1, 2]})))
case("RECURSIVE an exact round-trip is ACCEPTED (positive control)",
     lambda: CS({"a": {"b": [1, True, "x"], "c": {"d": 0}}},
                {"a": {"b": [1, True, "x"], "c": {"d": 0}}}) == [])
case("RECURSIVE mismatches report a JSON-style path",
     lambda: CS({"a": {"b": [{"c": 1}]}}, {"a": {"b": [{"c": "1"}]}})[0].startswith("$.a.b[0].c:"))
case("RECURSIVE container equality is not used as a type check",
     lambda: "compare_structural" in (REPO / "eval" / "corrected_preflight_v2_receipt.py").read_text()
             and CS({"x": 0}, {"x": False}) != [])


# ---------- the same, end to end through a real receipt ----------------------

case("NESTED facts.child_exit 0 -> false is REJECTED by receipt and gate",
     lambda: _stored("attempt-001", "execution-contract.json",
                     lambda d: d["facts"].__setitem__("child_exit", False)))
case("NESTED facts.watchdog_fired false -> 0 is REJECTED by receipt and gate",
     lambda: _stored("attempt-002", "execution-contract.json",
                     lambda d: d["facts"].__setitem__("watchdog_fired", 0)))
case("NESTED a nested list element type change is REJECTED end to end",
     lambda: _stored("attempt-001", "execution-contract.json",
                     lambda d: d["facts"].__setitem__("models", [1])))
case("NESTED a nested observed key type change is REJECTED end to end",
     lambda: _stored("attempt-002", "immutable-inputs.json",
                     lambda d: d["observed"].__setitem__("arm", 0)))


def _round_trip_control() -> bool:
    """A receipt whose artifacts are rewritten with identical content still
    verifies -- so the rejections above are about content, not about touching."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        rp = res / CPRCPT.RECEIPT_NAME
        f = res / "attempt-001" / "execution-contract.json"
        f.write_text(json.dumps(json.loads(f.read_text())))
        _remanifest_and_rebind(res, "attempt-001", rp)
        return CPRCPT.verify_receipt(rp, wt) == []


case("NESTED an identical-content rewrite still verifies (positive control)",
     _round_trip_control)


# ---------- 2. truthful receipt state in the root Void record ----------------

def _root_void_record(receipt_written: str) -> str:
    """Call the runner's own formatter directly, for both receipt states.

    Forcing a real marker failure would mean mutating something registered, so
    the formatting helper is extracted and tested instead -- exactly the
    fallback the instruction allows.
    """
    src = SRC[SRC.index("format_root_void() {"):]
    src = src[:src.index("\n}\n") + 3]
    with tempfile.TemporaryDirectory() as td:
        f = pathlib.Path(td) / "h.sh"; f.write_text(src)
        r = subprocess.run(
            ["bash", "-c", f"source '{f}'; format_root_void "
                           f"'COMPLETE_MARKER_WRITE_FAILED' 'post-receipt' 2 2 {receipt_written}"],
            capture_output=True, text=True)
        return r.stdout


case("VOIDREC receipt_written: no when no receipt was minted",
     lambda: "receipt_written: no" in _root_void_record("0")
             and "receipt_written: yes" not in _root_void_record("0"))
case("VOIDREC receipt_written: yes after the receipt was minted",
     lambda: "receipt_written: yes" in _root_void_record("1"))
case("VOIDREC the minted-then-void record calls the receipt incomplete/unusable",
     lambda: "incomplete/unusable" in _root_void_record("1"))
case("VOIDREC the minted-then-void record says it is preserved as evidence",
     lambda: "receipt_preserved_as_evidence: yes" in _root_void_record("1"))
case("VOIDREC gate_authorization: none in BOTH states",
     lambda: all("gate_authorization: none" in _root_void_record(s) for s in ("0", "1")))
case("VOIDREC the call count and attempts passed appear in BOTH states",
     lambda: all("calls_executed: 2" in _root_void_record(s)
                 and "attempts_passed: 2" in _root_void_record(s) for s in ("0", "1")))

case("VOIDREC RECEIPT_WRITTEN starts at 0 and is set only after a successful mint",
     lambda: "RECEIPT_WRITTEN=0" in SRC
             and SRC.index("RECEIPT_WRITTEN=1") > SRC.index("corrected_preflight_v2_receipt.py")
             and "set ONLY after the writer returned successfully" in SRC)
case("VOIDREC the halt message never claims no receipt when one exists",
     lambda: 'if [ "$RECEIPT_WRITTEN" = "1" ]; then' in SRC
             and "A receipt artifact WAS written" in SRC
             and SRC.count('say "No receipt was written."') == 1)
case("VOIDREC the runner never deletes or overwrites a written receipt",
     lambda: not re.search(r"(rm|mv|>)\s*[^|\n]*\$RECEIPT_NAME", CODE.replace(
         '--out "$RESULTS/$RECEIPT_NAME"', "")))
case("VOIDREC a Void before the receipt reports receipt_written: no",
     lambda: "receipt_written: no" in _root_void_record("0"))


def _refusal_records_no_receipt() -> bool:
    """The live refusal path: two passes, mint refused, root record says no."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); _wt(tmp)
        old = (CPRCPT._TEST_LOCK_OVERRIDE, CPRCPT._TEST_PIN_OVERRIDE)
        CPRCPT._TEST_LOCK_OVERRIDE = CPRCPT._TEST_PIN_OVERRIDE = None
        try:
            r = _run(_env(tmp), tmp)
        finally:
            CPRCPT._TEST_LOCK_OVERRIDE, CPRCPT._TEST_PIN_OVERRIDE = old
        tv = (_res(tmp) / "TRANCHE-VOID.txt")
        return (r.returncode == VOID and tv.is_file()
                and "receipt_written: no" in tv.read_text()
                and "gate_authorization: none" in tv.read_text()
                and not _receipt(tmp).exists()
                and all((a / "VERDICT.txt").read_bytes() == b"PASS\n"
                        for a in _atts(tmp)))


case("VOIDREC a live receipt refusal records receipt_written: no and keeps both "
     "PASS verdicts", _refusal_records_no_receipt)


def _incomplete_outcome_stays_locked() -> bool:
    """A receipt without its completion marker keeps the gate LOCKED."""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td); res, wt = _built(tmp)
        if _receipt_side(CPGATE.check("x1-baseline", wt, wt, res)):
            return False
        (res / CPRCPT.COMPLETE_MARKER).unlink()
        reasons = CPGATE.check("x1-baseline", wt, wt, res)
        return (any("COMPLETE_MARKER_ABSENT" in r for r in reasons)
                and (res / CPRCPT.RECEIPT_NAME).is_file())   # preserved, not deleted


case("VOIDREC an incomplete post-receipt outcome keeps the gate LOCKED while the "
     "receipt is preserved", _incomplete_outcome_stays_locked)


def main() -> int:
    width = max(len(n) for n, _ in CASES)
    failed = 0
    print(f"{len(CASES)} static + stub cases — NO model request, NO network call")
    print("design inputs: SYNTHETIC archive with injected constants; no outcome "
          "depends on whether the private archive exists\n")
    # No SKIP outcome exists: every case runs on synthetic fixtures. A case that
    # cannot run has failed.
    for name, fn in CASES:
        try:
            ok = bool(fn())
            status = "PASS" if ok else "FAIL"
        except Exception as exc:
            ok, status = False, "FAIL"
            name = f"{name}  [raised {type(exc).__name__}: {exc}]"
        print(f"  {status}  {name:<{width}}")
        failed += not ok
    print(f"\n{len(CASES) - failed}/{len(CASES)} cases behaved as specified, 0 skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
