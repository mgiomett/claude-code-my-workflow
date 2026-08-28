#!/usr/bin/env python3
"""
diagnostic_runtime.py — pin the diagnostic-specific runtime, fail closed.

    python3 eval/diagnostic_runtime.py verify [--json]
    python3 eval/diagnostic_runtime.py write-lock        # preparation only

Exit 0 = every registered diagnostic component is present and hashes match.
Exit 3 = VOID, with a mechanical reason.

WHY THIS EXISTS
    `probe_bases.lock.json` pins the PRODUCTION runtime, and `probe_gate.py`
    enforces it. The diagnostic modules are not in that set, so a mutation to the
    Tranche-1 runner, its contract or its classifier would have sailed past every
    pre- and post-call check. **Registering a file in the archive is a record,
    not an enforcement**: the archive is never consulted at run time.

    So the diagnostic runtime gets its own lock and its own enforcement, and the
    production lock is left exactly as it is. `probe_gate.py`,
    `probe_contract.py`, the production runner, the production lock semantics,
    the verifier, the profiles and the archived result are not touched.

THE PINNED SET
    Every diagnostic-specific module that executes during a Tranche-1 call and
    can influence what is recorded:

        run_diagnostic_tranche1.sh    the runner itself
        diagnostic_contract.py        decides whether a call is interpretable
        diagnostic_classify.py        decides whether an observation is valid
        diagnostic_runtime.py         this file — the check is itself pinned,
                                      or swapping it out would disable the check

    Production components stay under `probe_gate.py`. The two sets are disjoint
    and separately enforced; nothing here weakens or duplicates the production
    path.

MISSING, EXTRA, MISMATCHED — ALL VOID
    A registered component absent from disk is Void. A component present but
    unregistered is Void: an unpinned module that runs is not pinned at all. A
    hash mismatch is Void. There is no partial credit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

OK, VOID = 0, 3
REPO = pathlib.Path(__file__).resolve().parent.parent
LOCK = REPO / "eval" / "diagnostic_runtime.lock.json"

# Relative to the repository root, so the lock is portable and readable.
PINNED = [
    "eval/run_diagnostic_tranche1.sh",
    "eval/diagnostic_contract.py",
    "eval/diagnostic_classify.py",
    "eval/diagnostic_runtime.py",
]


def sha(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def observed() -> dict[str, str | None]:
    """sha256 of every pinned component; None when the file is absent, so
    absence is a mismatch rather than a silently skipped check."""
    out: dict[str, str | None] = {}
    for rel in PINNED:
        p = REPO / rel
        out[rel] = sha(p) if p.is_file() else None
    return out


def verify(lock_path: pathlib.Path | None = None) -> tuple[list[str], dict]:
    lock_path = lock_path or LOCK
    obs = observed()
    if not lock_path.is_file():
        return ([f"DIAG_LOCK_ABSENT: no diagnostic runtime lock at {lock_path}; "
                 f"run `diagnostic_runtime.py write-lock` during preparation"], obs)
    try:
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        return ([f"DIAG_LOCK_MALFORMED: {e}"], obs)

    want = lock.get("runtime_identity")
    if not isinstance(want, dict) or not want:
        return (["DIAG_LOCK_EMPTY: the lock registers no components"], obs)

    reasons: list[str] = []
    for rel in sorted(set(want) | set(obs)):
        w, g = want.get(rel), obs.get(rel)
        if rel not in obs:
            reasons.append(f"DIAG_RUNTIME_UNKNOWN: {rel} is registered but is not "
                           f"part of the diagnostic runtime set")
        elif g is None:
            reasons.append(f"DIAG_RUNTIME_MISSING: {rel} is registered but absent "
                           f"from disk")
        elif rel not in want:
            reasons.append(f"DIAG_RUNTIME_UNREGISTERED: {rel} executes during a "
                           f"diagnostic call but is not pinned")
        elif w != g:
            reasons.append(f"DIAG_RUNTIME_SHA: {rel} registered {str(w)[:16]}..., "
                           f"found {str(g)[:16]}...")
    return reasons, obs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["verify", "write-lock"])
    ap.add_argument("--lock", default=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    lock_path = pathlib.Path(a.lock) if a.lock else LOCK

    if a.action == "write-lock":
        obs = observed()
        missing = [k for k, v in obs.items() if v is None]
        if missing:
            print(f"REFUSED: cannot pin absent component(s): {missing}", file=sys.stderr)
            return VOID
        lock_path.write_text(json.dumps({
            "schema_version": "1.0.0",
            "note": ("Diagnostic-specific runtime lock for Tranche 1. Enforced at "
                     "run time by diagnostic_runtime.py -- before the first call, "
                     "after every call, and before any observation is recorded. "
                     "Production components remain pinned by "
                     "probe_bases.lock.json and enforced by probe_gate.py; the "
                     "two sets are disjoint."),
            "runtime_identity": obs,
        }, indent=2) + "\n")
        print(f"  wrote {lock_path.relative_to(REPO)}")
        for k, v in obs.items():
            print(f"    {k:42s} {v[:16]}")
        return OK

    reasons, obs = verify(lock_path)
    if a.json:
        print(json.dumps({"void": bool(reasons), "reasons": reasons,
                          "observed": obs}, indent=2))
    else:
        print("diagnostic-runtime")
        print(f"  lock       : {lock_path}")
        print(f"  components : {len(PINNED)}")
        for r in reasons:
            print(f"  VOID  {r}")
        print("diagnostic-runtime: all pinned components match" if not reasons
              else f"diagnostic-runtime: {len(reasons)} mismatch(es) -> VOID")
    return OK if not reasons else VOID


if __name__ == "__main__":
    sys.exit(main())
