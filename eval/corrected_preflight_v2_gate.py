#!/usr/bin/env python3
"""
corrected_preflight_v2_gate.py — the prospective X1 gate.

    python3 eval/corrected_preflight_v2_gate.py check --arm x1-baseline \
        --preflight-worktree PROD_BASE --arm-worktree ARM_CHECKOUT \
        --results RESULTS_ROOT

Exit 0 = the gate opens. Exit 3 = locked, with mechanical reasons.

TWO WORKTREES, NOT ONE
    The receipt binds the PRODUCTION PREFLIGHT worktree's commit -- the base the
    preflight ran on. The arm being unlocked is a DIFFERENT checkout: the
    treatment base necessarily sits at a different commit, because it carries the
    treatment patch. An earlier version passed the downstream worktree into
    receipt verification, so a perfectly good receipt could never open
    x1-treatment: it reported RECEIPT_STALE on a commit that was never supposed
    to match.

    The two identities are now separate arguments and are checked separately:

      1. the receipt is verified against `--preflight-worktree`;
      2. `--arm-worktree` is validated against that ARM's registered immutable
         inputs, via the unchanged probe_gate;
      3. the arm worktree's HEAD is never compared to the receipt's commit.

NON-REDIRECTABLE VALIDATION
    The gate used to shell out to `probe_gate.py` with an inherited environment,
    so `PROBE_LOCK` could point "registered arm inputs" at a synthetic lock
    registering whatever commit the caller liked. All canonical validation now
    runs through `R.canonical_inputs_check`, which strips every `PROBE_*` /
    `CPF2_*` variable and uses the canonical public lock. The synthetic suite
    injects through a Python-internal seam the installed CLI cannot select.

EXACTLY ONE RECEIPT
    Zero locks the gate, and so does more than one. "Any valid receipt wins"
    would let a valid receipt sit beside a stale or malformed one and still open
    the gate, which makes the stale artifact harmless to leave lying around --
    precisely the wrong incentive.
"""
from __future__ import annotations
import argparse, pathlib, subprocess, sys

OK, LOCKED = 0, 3
REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "eval"))
import corrected_preflight_v2_receipt as R  # noqa: E402

REJECTED_NAMES = {"PASS-RECEIPT.json", "PASSED"}
EXPLORATORY_MARKERS = {"observation.json", "DIAGNOSTIC-ONLY.txt",
                       "observation.candidate.json"}


def check(arm: str, preflight_worktree: pathlib.Path, arm_worktree: pathlib.Path,
          results: pathlib.Path) -> list[str]:
    reasons: list[str] = []
    if not results.exists():
        return [f"NO_RESULTS: {results} does not exist; X1 stays locked"]

    for p in sorted(results.rglob("*")):
        if not p.is_file():
            continue
        if p.name in REJECTED_NAMES:
            reasons.append(f"WRONG_RECEIPT_TYPE: {p.name} is the original production "
                           f"artifact and cannot open this gate")
        if p.name in EXPLORATORY_MARKERS:
            reasons.append(f"EXPLORATORY_ARTIFACT: {p.name} cannot open this gate")

    receipts = sorted(results.rglob(R.RECEIPT_NAME))
    if len(receipts) == 0:
        reasons.append(f"NO_CORRECTED_RECEIPT: no {R.RECEIPT_NAME} under {results}")
        return reasons
    if len(receipts) > 1:
        reasons.append(f"MULTIPLE_RECEIPTS: {len(receipts)} corrected receipts found; "
                       f"exactly one is required, so the gate locks rather than "
                       f"picking a winner")
        return reasons

    # Three INDEPENDENT checks. Each can fail on its own; none substitutes for
    # another. All canonical validation runs with a sanitized environment against
    # the canonical public lock, so a caller cannot redirect it with PROBE_LOCK,
    # PROBE_TEST_MODE or any other PROBE_*/CPF2_* variable.

    # 1. the receipt, verified against the PREFLIGHT worktree
    reasons += [f"{receipts[0].name}: {p}"
                for p in R.verify_receipt(receipts[0], preflight_worktree)]

    # 2. the PRODUCTION preflight worktree against its registered inputs. The
    #    receipt only compares a commit; it never checked that the checkout was
    #    clean, correctly settled and undrifted.
    reasons += [f"PREFLIGHT_{x}" for x in
                R.canonical_inputs_check("production", preflight_worktree)]

    # 3. the ARM worktree against THAT arm's registered inputs. Its commit is
    #    deliberately never compared to the receipt's production commit.
    reasons += [f"ARM_{x}" for x in R.canonical_inputs_check(arm, arm_worktree)]
    return reasons


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["check"])
    ap.add_argument("--arm", required=True, choices=["x1-baseline", "x1-treatment"])
    ap.add_argument("--preflight-worktree", required=True,
                    help="the registered production base the preflight ran on")
    ap.add_argument("--arm-worktree", required=True,
                    help="the arm checkout being unlocked (a DIFFERENT commit)")
    ap.add_argument("--results", required=True)
    a = ap.parse_args()
    reasons = check(a.arm, pathlib.Path(a.preflight_worktree),
                    pathlib.Path(a.arm_worktree), pathlib.Path(a.results))
    print(f"corrected-preflight-v2-gate [{a.arm}]")
    print(f"  preflight worktree : {a.preflight_worktree}")
    print(f"  arm worktree       : {a.arm_worktree}")
    for r in reasons:
        print(f"  LOCKED  {r}")
    print("corrected-preflight-v2-gate: OPEN" if not reasons
          else "corrected-preflight-v2-gate: LOCKED")
    return OK if not reasons else LOCKED


if __name__ == "__main__":
    sys.exit(main())
