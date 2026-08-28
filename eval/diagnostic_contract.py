#!/usr/bin/env python3
"""
diagnostic_contract.py — the Tranche-1 execution contract.

    python3 eval/diagnostic_contract.py --stream <stream.jsonl> \
        --child-exit N --watchdog-fired true|false [--json]

Exit 0 = the contract holds. Exit 3 = VOID, with mechanical reasons.

WHY A SEPARATE FILE, AND NOT AN EDIT
    `probe_contract.py` is runtime-pinned in `probe_bases.lock.json` and is what
    the confirmatory production probe runs. Editing it to accept a one-read
    prompt would change its hash, invalidate the lock, and alter the instrument
    that produced the archived 2026-08-28 result. So it is not edited. This
    module **reuses it by composition**: every fail-closed check the production
    contract performs — child exit, watchdog, authentication, complete result,
    strict boolean `is_error`, finite `total_cost_usd`, the distinct-request-id
    turn cap, exact model, exact final text, stream parsing — runs here
    unchanged. Only the expected READ SEQUENCE differs, and it differs because
    the Tranche-1 prompt is deliberately a different prompt.

THE DIAGNOSTIC READ CONTRACT
    exactly ONE tool call, a `Read`, of exactly `scripts/R/03_analyze.R`.

    `.claude/rules/quality-gates.md` **must not be read**. That is the whole
    point of Tranche 1: the production probe read it as a file, and H1 says that
    read may be what suppressed its load as a rule. A run that reads it has not
    tested H1 and is VOID, not merely mismatched — so the absence is asserted
    explicitly and separately, rather than left implicit in the sequence check.

WHAT THIS MODULE DOES NOT DO
    It does not classify the rule-loading observation, does not emit PASS or
    FAIL, and does not compare anything against a registered expected rule set.
    Tranche 1 is exploratory: it reports what happened. See
    `diagnostic_classify.py`.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import probe_contract  # noqa: E402  (needs the path above)

OK, VOID = 0, 3

DIAG_READS = ["scripts/R/03_analyze.R"]
FORBIDDEN_READ = ".claude/rules/quality-gates.md"


def check(stream: pathlib.Path, child_exit: int | None, watchdog_fired: bool,
          worktree: str = "") -> tuple[list[str], dict]:
    """Every production check, with the diagnostic read sequence."""
    # Set on the imported module rather than editing its source: the file's bytes
    # and hash stay exactly as registered in the lock. A fresh process per run
    # makes this unambiguous.
    original = probe_contract.EXPECTED_READS
    probe_contract.EXPECTED_READS = list(DIAG_READS)
    try:
        reasons, facts = probe_contract.check(stream, child_exit, watchdog_fired,
                                              worktree)
    finally:
        probe_contract.EXPECTED_READS = original

    facts["diagnostic_expected_reads"] = list(DIAG_READS)
    reads = facts.get("reads") or []
    if FORBIDDEN_READ in reads:
        reasons.append(
            f"DIAG_FORBIDDEN_READ: {FORBIDDEN_READ} was read, but Tranche 1 exists "
            f"precisely to observe the run WITHOUT that read. A run that reads it "
            f"has not tested the hypothesis and is VOID.")
    return reasons, facts


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stream", required=True)
    ap.add_argument("--child-exit", default=None)
    ap.add_argument("--watchdog-fired", default="false")
    ap.add_argument("--worktree", default="")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    try:
        child = int(a.child_exit) if a.child_exit not in (None, "", "unknown") else None
    except ValueError:
        child = None
    fired = str(a.watchdog_fired).lower() in ("1", "true", "yes")

    reasons, facts = check(pathlib.Path(a.stream), child, fired, a.worktree)

    if a.json:
        print(json.dumps({"void": bool(reasons), "reasons": reasons,
                          "facts": facts}, indent=2, default=str))
    else:
        print("diagnostic-contract")
        for k in ("child_exit", "watchdog_fired", "events", "assistant_events",
                  "distinct_request_ids", "total_cost_usd", "models", "reads",
                  "final_text"):
            if k in facts:
                print(f"  {k:22s}: {facts[k]}")
        for r in reasons:
            print(f"  VOID  {r}")
        print("diagnostic-contract: execution contract holds" if not reasons
              else f"diagnostic-contract: {len(reasons)} violation(s) -> VOID")
    return OK if not reasons else VOID


if __name__ == "__main__":
    sys.exit(main())
