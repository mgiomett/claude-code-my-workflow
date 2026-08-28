#!/usr/bin/env python3
"""
corrected_preflight_v2_contract.py — the corrected-preflight execution contract.

    python3 eval/corrected_preflight_v2_contract.py --stream S --child-exit N \
        --watchdog-fired true|false [--worktree W] [--json]

Exit 0 = the contract holds. Exit 3 = VOID.

Reuses `probe_contract.py` BY COMPOSITION and does not edit it: that file is
pinned in the production lock and is what the confirmatory production probe
runs. Every fail-closed check it performs runs here unchanged -- child exit,
watchdog, authentication, complete result, strict boolean `is_error`, finite
`total_cost_usd`, the distinct-request-id turn cap, exact model, exact final
text, stream parsing. Only the expected READ sequence differs, because the
corrected stimulus is a one-Read prompt.

`.claude/rules/quality-gates.md` -- or any other `.claude/rules` file -- being
read is VOID, not a mismatch: the whole point of the corrected preflight is to
observe automatic loading WITHOUT reading a rule file, so a run that reads one
has not performed the experiment.

This module makes no PASS/FAIL judgement about rule loading. Scoring is
`scripts/check-instructions-loaded.py` with its existing bytes.
"""
from __future__ import annotations
import argparse, json, pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import probe_contract  # noqa: E402

OK, VOID = 0, 3
CPF2_READS = ["scripts/R/03_analyze.R"]
RULES_DIR_FRAGMENT = ".claude/rules/"


def check(stream: pathlib.Path, child_exit: int | None, watchdog_fired: bool,
          worktree: str = "") -> tuple[list[str], dict]:
    original = probe_contract.EXPECTED_READS
    probe_contract.EXPECTED_READS = list(CPF2_READS)
    try:
        reasons, facts = probe_contract.check(stream, child_exit, watchdog_fired, worktree)
    finally:
        probe_contract.EXPECTED_READS = original
    facts["cpf2_expected_reads"] = list(CPF2_READS)
    for r in facts.get("reads") or []:
        if RULES_DIR_FRAGMENT in r:
            reasons.append(
                f"CPF2_FORBIDDEN_RULE_READ: {r} was read. The corrected preflight "
                f"exists to observe automatic loading WITHOUT reading a rule file; "
                f"a run that reads one has not performed the experiment and is VOID.")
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
        print(json.dumps({"void": bool(reasons), "reasons": reasons, "facts": facts},
                         indent=2, default=str))
    else:
        print("corrected-preflight-v2-contract")
        for k in ("child_exit", "watchdog_fired", "events", "distinct_request_ids",
                  "total_cost_usd", "models", "reads", "final_text"):
            if k in facts:
                print(f"  {k:22s}: {facts[k]}")
        for r in reasons:
            print(f"  VOID  {r}")
        print("corrected-preflight-v2-contract: holds" if not reasons
              else f"corrected-preflight-v2-contract: {len(reasons)} violation(s) -> VOID")
    return OK if not reasons else VOID


if __name__ == "__main__":
    sys.exit(main())
