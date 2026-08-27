#!/usr/bin/env python3
"""
probe_gate.py — enforce immutable inputs, and issue/validate PASS receipts.

    python3 eval/probe_gate.py check-inputs --arm production --worktree <dir> [--json]
    python3 eval/probe_gate.py write-receipt --arm production --worktree <dir> --out <dir>
    python3 eval/probe_gate.py check-receipt --arm x1-baseline --worktree <dir> \
        --results <results-root>

Exit 0 = the gate is open. Exit 3 = VOID / refused, with mechanical reasons.

IMMUTABLE INPUTS ARE COMPARED, NOT RECORDED
    The previous runner hashed its inputs into the run record. Recording a hash
    proves nothing at run time: a probe worktree can be perfectly CLEAN and
    sitting at the wrong commit, and a recorded hash would faithfully record the
    wrong thing. Everything below is compared against a registered expected
    value before the probe starts, and a mismatch is VOID:

        * the worktree commit, per arm, from eval/probe_bases.lock.json
        * .claude/settings.json sha256 AND byte parity with eval/settings.eval.json
        * the selected arm's profile sha256
        * the verifier's sha256 and that of EVERY transitive local module it
          imports -- a verifier is only as fixed as its dependencies
        * the S6 treatment state, for the treatment arm
        * (in the runner) the Claude executable version and sha256, before and
          after

THE PASS RECEIPT
    The X1 gate used to open on the mere existence of a file called `PASSED`. A
    stale file from an earlier pin, profile, verifier or commit would have opened
    it. A receipt now records the full identity under which production passed,
    and the gate re-derives that identity at use time and requires equality.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import pathlib
import subprocess
import sys

OK, VOID = 0, 3
REPO = pathlib.Path(__file__).resolve().parent.parent
LOCK = pathlib.Path(os.environ.get("PROBE_LOCK",
                                   REPO / "eval" / "probe_bases.lock.json"))
PIN = REPO / "eval" / "execution_pin.json"
SETTINGS = REPO / "eval" / "settings.eval.json"
VERIFIER = REPO / "scripts" / "check-instructions-loaded.py"

# Every module that actually EXECUTES during a live probe, hashed and compared.
# The earlier lock pinned only the verifier and its imports; but the runner, the
# contract parser, the settlement poller and the gate itself all decide the
# verdict, and treatment validation shells out to check-rule-scoping.py, which
# imports rule_frontmatter.py. An unpinned module that can change the verdict is
# not pinned at all.
RUNTIME_MODULES = [
    REPO / "eval" / "run_integration_probe_v2.sh",
    REPO / "eval" / "probe_contract.py",
    REPO / "eval" / "probe_gate.py",
    REPO / "eval" / "probe_settle.py",
    REPO / "scripts" / "check-instructions-loaded.py",
    REPO / "scripts" / "eval_profile.py",
    REPO / "scripts" / "check-rule-scoping.py",
    REPO / "scripts" / "rule_frontmatter.py",
]


def runtime_identity() -> dict[str, str]:
    """sha256 of every component that runs during a probe and can change its
    verdict. Missing files are recorded as None so absence is a mismatch, not a
    silently skipped check."""
    return {p.name: (sha(p) if p.exists() else None) for p in RUNTIME_MODULES}
PROFILES = {"production": "production.json",
            "x1-baseline": "x1-baseline.json",
            "x1-treatment": "x1-treatment.json"}
RECEIPT_NAME = "PASS-RECEIPT.json"


def sha(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def local_deps(entry: pathlib.Path) -> list[pathlib.Path]:
    """Every local module the entry point imports, transitively.

    Parsed with `ast`, not executed: importing a module to inspect it would run
    it. Only siblings that exist on disk are followed, so stdlib imports are
    ignored without a hardcoded allowlist.
    """
    seen: dict[str, pathlib.Path] = {}
    queue = [entry]
    while queue:
        f = queue.pop()
        try:
            tree = ast.parse(f.read_text(encoding="utf-8"))
        except (OSError, SyntaxError):
            continue
        names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names.add(node.module.split(".")[0])
        for n in names:
            cand = f.parent / f"{n}.py"
            if cand.exists() and n not in seen:
                seen[n] = cand
                queue.append(cand)
    return [seen[k] for k in sorted(seen)]


def verifier_identity() -> dict[str, str]:
    ident = {VERIFIER.name: sha(VERIFIER)}
    for d in local_deps(VERIFIER):
        ident[d.name] = sha(d)
    return ident


def git_head(wt: pathlib.Path) -> str | None:
    r = subprocess.run(["git", "-C", str(wt), "rev-parse", "HEAD"],
                       capture_output=True, text=True)
    return r.stdout.strip() or None


def git_dirty(wt: pathlib.Path) -> str:
    return subprocess.run(["git", "-C", str(wt), "status", "--porcelain"],
                          capture_output=True, text=True).stdout


def identity(arm: str, wt: pathlib.Path) -> dict:
    prof = REPO / "eval" / "profiles" / PROFILES[arm]
    settings = wt / ".claude" / "settings.json"
    pin = json.loads(PIN.read_text()) if PIN.exists() else {}
    return {
        "arm": arm,
        "worktree_commit": git_head(wt),
        "settings_sha256": sha(settings) if settings.exists() else None,
        "profile_path": f"eval/profiles/{PROFILES[arm]}",
        "profile_sha256": sha(prof) if prof.exists() else None,
        "verifier_identity": verifier_identity(),
        "runtime_identity": runtime_identity(),
        "settings_canonical_sha256": sha(SETTINGS) if SETTINGS.exists() else None,
        "claude_version": pin.get("claude_version_number"),
        "claude_sha256": pin.get("sha256"),
    }


def check_inputs(arm: str, wt: pathlib.Path) -> tuple[list[str], dict]:
    reasons: list[str] = []
    obs = identity(arm, wt)

    if not LOCK.exists():
        return [f"LOCK_ABSENT: no registered probe bases at {LOCK}; run "
                f"eval/prepare_probe_bases.sh first"], obs
    lock = json.loads(LOCK.read_text())

    # --- worktree commit, compared not recorded ------------------------------
    want_commit = (lock.get("bases") or {}).get(arm, {}).get("commit")
    if not want_commit:
        reasons.append(f"LOCK_NO_ARM: {arm} is not registered in {LOCK.name}")
    elif obs["worktree_commit"] != want_commit:
        reasons.append(
            f"WORKTREE_COMMIT: registered {want_commit}, found "
            f"{obs['worktree_commit']} -- a CLEAN worktree at the wrong commit "
            f"is still the wrong inputs")
    dirty = git_dirty(wt)
    if dirty.strip():
        reasons.append(f"WORKTREE_DIRTY: {len(dirty.splitlines())} entries")

    # --- settings: hash AND byte parity --------------------------------------
    settings = wt / ".claude" / "settings.json"
    if not settings.exists():
        reasons.append("SETTINGS_ABSENT: the probe worktree has no .claude/settings.json")
    else:
        want_sha = lock.get("settings_sha256")
        if want_sha and obs["settings_sha256"] != want_sha:
            reasons.append(f"SETTINGS_SHA: registered {want_sha}, found "
                           f"{obs['settings_sha256']}")
        if not SETTINGS.exists():
            reasons.append("SETTINGS_CANON_ABSENT: eval/settings.eval.json is missing")
        elif settings.read_bytes() != SETTINGS.read_bytes():
            reasons.append("SETTINGS_PARITY: the worktree settings are not "
                           "byte-identical to eval/settings.eval.json")

    # --- profile --------------------------------------------------------------
    want_prof = (lock.get("profiles") or {}).get(arm)
    if want_prof and obs["profile_sha256"] != want_prof:
        reasons.append(f"PROFILE_SHA: registered {want_prof}, found "
                       f"{obs['profile_sha256']}")

    # --- verifier and every transitive local dependency -----------------------
    want_ver = lock.get("verifier_identity") or {}
    got_ver = obs["verifier_identity"]
    for name in sorted(set(want_ver) | set(got_ver)):
        if name not in got_ver:
            reasons.append(f"VERIFIER_DEP_MISSING: {name} is registered but absent")
        elif name not in want_ver:
            reasons.append(f"VERIFIER_DEP_NEW: {name} is imported but not registered")
        elif want_ver[name] != got_ver[name]:
            reasons.append(f"VERIFIER_SHA: {name} registered {want_ver[name][:16]}..., "
                           f"found {got_ver[name][:16]}...")

    # --- every live runtime component -----------------------------------------
    want_rt = lock.get("runtime_identity") or {}
    got_rt = obs["runtime_identity"]
    for name in sorted(set(want_rt) | set(got_rt)):
        if got_rt.get(name) is None:
            reasons.append(f"RUNTIME_MISSING: {name} is registered but absent on disk")
        elif name not in want_rt:
            reasons.append(f"RUNTIME_UNREGISTERED: {name} executes during a probe "
                           f"but is not pinned in the lock")
        elif want_rt[name] != got_rt[name]:
            reasons.append(f"RUNTIME_SHA: {name} registered {want_rt[name][:16]}..., "
                           f"found {str(got_rt[name])[:16]}...")

    want_canon = lock.get("settings_canonical_sha256")
    if want_canon and obs["settings_canonical_sha256"] != want_canon:
        reasons.append("SETTINGS_CANON_SHA: eval/settings.eval.json itself changed "
                       "since the lock was written")

    # --- execution pin --------------------------------------------------------
    if lock.get("claude_version") and obs["claude_version"] != lock["claude_version"]:
        reasons.append(f"PIN_VERSION: lock registered {lock['claude_version']}, "
                       f"execution_pin.json says {obs['claude_version']}")
    if lock.get("claude_sha256") and obs["claude_sha256"] != lock["claude_sha256"]:
        reasons.append("PIN_SHA: the execution pin's sha256 differs from the lock")

    # --- treatment S6 ---------------------------------------------------------
    if arm == "x1-treatment":
        r = subprocess.run(
            [sys.executable, str(REPO / "scripts" / "check-rule-scoping.py"),
             "--profile", str(REPO / "eval" / "profiles" / PROFILES[arm]),
             "--rules-dir", str(wt / ".claude" / "rules")],
            capture_output=True, text=True)
        obs["s6_exit"] = r.returncode
        if r.returncode != 0:
            reasons.append("S6_STATE: the treatment worktree does not carry exactly "
                           "the nine registered paths")
    return reasons, obs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["check-inputs", "write-receipt", "check-receipt"])
    ap.add_argument("--arm", required=True, choices=sorted(PROFILES))
    ap.add_argument("--worktree", required=True)
    ap.add_argument("--out", default=None)
    ap.add_argument("--results", default=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    wt = pathlib.Path(a.worktree)

    if a.action == "check-inputs":
        reasons, obs = check_inputs(a.arm, wt)
        if a.json:
            print(json.dumps({"void": bool(reasons), "reasons": reasons,
                              "observed": obs}, indent=2, default=str))
        else:
            print("probe-gate check-inputs")
            print(f"  arm       : {a.arm}")
            print(f"  commit    : {obs['worktree_commit']}")
            print(f"  settings  : {str(obs['settings_sha256'])[:16]}")
            print(f"  profile   : {str(obs['profile_sha256'])[:16]}")
            print(f"  verifier  : {len(obs['verifier_identity'])} module(s) hashed")
            for r in reasons:
                print(f"  VOID  {r}")
            print("probe-gate: immutable inputs match" if not reasons
                  else f"probe-gate: {len(reasons)} mismatch(es) -> VOID")
        return OK if not reasons else VOID

    if a.action == "write-receipt":
        out = pathlib.Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        rec = identity(a.arm, wt)
        rec["receipt_version"] = "1.0.0"
        (out / RECEIPT_NAME).write_text(json.dumps(rec, indent=2) + "\n")
        print(f"  wrote {out / RECEIPT_NAME}")
        return OK

    # check-receipt: the downstream gate
    results = pathlib.Path(a.results)
    receipts = sorted(results.glob(f"production/**/{RECEIPT_NAME}"))
    if not receipts:
        print("  REFUSED: no production PASS receipt exists. x1-baseline and "
              "x1-treatment stay locked until production passes under the "
              "current pin, profile, verifier, settings and commit.")
        return VOID
    now = identity("production", pathlib.Path(
        str(results.parent / "production") if (results.parent / "production").exists()
        else wt))
    fields = ["worktree_commit", "settings_sha256", "profile_sha256",
              "verifier_identity", "runtime_identity", "settings_canonical_sha256",
              "claude_version", "claude_sha256"]
    for rp in reversed(receipts):                 # newest attempt first
        try:
            rec = json.loads(rp.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        diffs = [f for f in fields if rec.get(f) != now.get(f)]
        if not diffs:
            print(f"  receipt accepted: {rp}")
            return OK
        print(f"  receipt REJECTED (stale): {rp}")
        for f in diffs:
            print(f"      {f}: receipt={str(rec.get(f))[:40]}  now={str(now.get(f))[:40]}")
    print("  REFUSED: every production receipt is stale under the current "
          "identity. A file named PASSED is not a licence to proceed.")
    return VOID


if __name__ == "__main__":
    sys.exit(main())
