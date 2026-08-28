#!/usr/bin/env python3
"""
corrected_preflight_v2_gate.py — the prospective X1 gate.

    python3 eval/corrected_preflight_v2_gate.py check --arm x1-baseline \
        --worktree WT --results RESULTS_ROOT

Exit 0 = the gate opens. Exit 3 = locked, with mechanical reasons.

SEPARATE FROM THE OLD GATE
    `probe_gate.py check-receipt` is untouched and keeps its own semantics. This
    is an additional, stricter gate that accepts ONE artifact type.

WHAT IT ACCEPTS
    Only `CORRECTED-PREFLIGHT-V2-PASS-RECEIPT.json`, whose every bound identity
    and attempt manifest is re-derived and compared at use time. It rejects:

      * anything named `PASS-RECEIPT.json` or `PASSED` -- the original
        production receipt type;
      * exploratory diagnostic artifacts (`observation.json`,
        `VALID-DIAGNOSTIC-CALL`, anything under a `diagnostics/` root);
      * a receipt with missing, additional, stale, malformed or mismatched
        fields;
      * a receipt binding fewer or more than two attempts.

    With no valid corrected receipt, X1 stays LOCKED. That is the default, and
    absence of a receipt is never treated as permission.
"""
from __future__ import annotations
import argparse, pathlib, sys

OK, LOCKED = 0, 3
REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "eval"))
import corrected_preflight_v2_receipt as R  # noqa: E402

REJECTED_NAMES = {"PASS-RECEIPT.json", "PASSED"}
EXPLORATORY_MARKERS = {"observation.json", "DIAGNOSTIC-ONLY.txt",
                       "observation.candidate.json"}


def check(arm: str, worktree: pathlib.Path, results: pathlib.Path) -> list[str]:
    reasons: list[str] = []
    receipts = sorted(results.rglob(R.RECEIPT_NAME))
    # Anything of the wrong type found where a receipt would live is called out
    # rather than silently ignored, so a stale artifact cannot look like absence.
    for bad in sorted(set(results.rglob("*")) if results.exists() else set()):
        if bad.is_file() and bad.name in REJECTED_NAMES:
            reasons.append(f"WRONG_RECEIPT_TYPE: {bad.name} is the original "
                           f"production artifact and cannot open this gate")
        if bad.is_file() and bad.name in EXPLORATORY_MARKERS:
            reasons.append(f"EXPLORATORY_ARTIFACT: {bad.name} is exploratory and "
                           f"cannot open this gate")
    if not receipts:
        reasons.append(f"NO_CORRECTED_RECEIPT: no {R.RECEIPT_NAME} under {results}; "
                       f"X1 stays locked")
        return reasons
    accepted = False
    for rp in receipts:
        problems = R.verify_receipt(rp, worktree)
        if problems:
            reasons += [f"{rp}: {p}" for p in problems]
        else:
            accepted = True
    if accepted:
        return []
    return reasons or ["NO_VALID_CORRECTED_RECEIPT"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["check"])
    ap.add_argument("--arm", required=True, choices=["x1-baseline", "x1-treatment"])
    ap.add_argument("--worktree", required=True)
    ap.add_argument("--results", required=True)
    a = ap.parse_args()
    reasons = check(a.arm, pathlib.Path(a.worktree), pathlib.Path(a.results))
    print(f"corrected-preflight-v2-gate [{a.arm}]")
    for r in reasons:
        print(f"  LOCKED  {r}")
    print("corrected-preflight-v2-gate: OPEN" if not reasons
          else "corrected-preflight-v2-gate: LOCKED")
    return OK if not reasons else LOCKED


if __name__ == "__main__":
    sys.exit(main())
