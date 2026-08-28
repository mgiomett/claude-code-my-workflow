#!/usr/bin/env python3
"""
corrected_preflight_v2_runtime.py — pin the corrected-preflight runtime.

    python3 eval/corrected_preflight_v2_runtime.py verify [--json] [--lock P]
    python3 eval/corrected_preflight_v2_runtime.py write-lock     # preparation only

Exit 0 = every registered component present and matching. Exit 3 = VOID.

Separate from the production lock (probe_bases.lock.json / probe_gate.py) and
from the diagnostic lock, because these are different instruments with different
lifecycles. Production components stay pinned where they are; nothing here
touches them.

PINNED
    Every executable local component of the corrected preflight, including this
    file: a checker that does not pin itself can be swapped out to disable the
    check. The profile and this lock are DATA, not executables; the profile's
    hash is bound separately by the receipt and re-derived by the gate.

Missing, extra and mismatched are all VOID. There is no partial credit.
"""
from __future__ import annotations
import argparse, hashlib, json, pathlib, sys

OK, VOID = 0, 3
REPO = pathlib.Path(__file__).resolve().parent.parent
LOCK = REPO / "eval" / "corrected_preflight_v2_runtime.lock.json"
PINNED = [
    "eval/run_corrected_preflight_v2.sh",
    "eval/corrected_preflight_v2_contract.py",
    "eval/corrected_preflight_v2_receipt.py",
    "eval/corrected_preflight_v2_gate.py",
    "eval/corrected_preflight_v2_runtime.py",
    "eval/corrected_preflight_v2_design.py",
    "eval/corrected_preflight_v2_evidence.py",
]


def sha(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def observed() -> dict[str, str | None]:
    return {r: (sha(REPO / r) if (REPO / r).is_file() else None) for r in PINNED}


def verify(lock_path: pathlib.Path | None = None) -> tuple[list[str], dict]:
    lock_path = lock_path or LOCK
    obs = observed()
    if not lock_path.is_file():
        return ([f"CPF2_LOCK_ABSENT: no lock at {lock_path}"], obs)
    try:
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        return ([f"CPF2_LOCK_MALFORMED: {e}"], obs)
    want = lock.get("runtime_identity")
    if not isinstance(want, dict) or not want:
        return (["CPF2_LOCK_EMPTY: the lock registers no components"], obs)
    reasons = []
    for rel in sorted(set(want) | set(obs)):
        w, g = want.get(rel), obs.get(rel)
        if rel not in obs:
            reasons.append(f"CPF2_RUNTIME_UNKNOWN: {rel} registered but not part of the set")
        elif g is None:
            reasons.append(f"CPF2_RUNTIME_MISSING: {rel} registered but absent")
        elif rel not in want:
            reasons.append(f"CPF2_RUNTIME_UNREGISTERED: {rel} executes but is not pinned")
        elif w != g:
            reasons.append(f"CPF2_RUNTIME_SHA: {rel} registered {str(w)[:16]}..., found {str(g)[:16]}...")
    return reasons, obs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["verify", "write-lock"])
    ap.add_argument("--lock", default=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    lp = pathlib.Path(a.lock) if a.lock else LOCK
    if a.action == "write-lock":
        obs = observed()
        missing = [k for k, v in obs.items() if v is None]
        if missing:
            print(f"REFUSED: cannot pin absent component(s): {missing}", file=sys.stderr)
            return VOID
        lp.write_text(json.dumps({
            "schema_version": "1.0.0",
            "note": ("Corrected-preflight-v2 runtime lock. Enforced before the "
                     "first call, after every call, and before scoring and "
                     "recording. Disjoint from the production and diagnostic "
                     "locks."),
            "runtime_identity": obs}, indent=2) + "\n")
        print(f"  wrote {lp.relative_to(REPO)}")
        for k, v in obs.items():
            print(f"    {k:46s} {v[:16]}")
        return OK
    reasons, obs = verify(lp)
    if a.json:
        print(json.dumps({"void": bool(reasons), "reasons": reasons, "observed": obs}, indent=2))
    else:
        print("corrected-preflight-v2-runtime")
        for r in reasons:
            print(f"  VOID  {r}")
        print("corrected-preflight-v2-runtime: all pinned components match" if not reasons
              else f"corrected-preflight-v2-runtime: {len(reasons)} mismatch(es) -> VOID")
    return OK if not reasons else VOID


if __name__ == "__main__":
    sys.exit(main())
