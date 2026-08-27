#!/usr/bin/env python3
"""
probe_contract.py — independently parse a probe transcript and decide whether
the run is INTERPRETABLE at all.

    python3 eval/probe_contract.py --stream <stream.jsonl> \
        --child-exit N --watchdog-fired true|false [--json]

Exit 0 = the execution contract holds. Exit 3 = VOID, with mechanical reasons.

WHY THIS EXISTS
    The verifier scores rule-loading events. It cannot tell whether the session
    that produced them actually did the probe. A run whose subprocess died, whose
    watchdog fired, whose budget stopped it, whose auth failed, or which simply
    read the wrong files, can still emit a plausible-looking `InstructionsLoaded`
    log — the startup events fire before anything else happens. Scoring such a
    log as PASS would be reading tea leaves.

    **An execution-contract deviation makes the probe uninterpretable, and
    uninterpretable is VOID — never PASS, never FAIL.** FAIL is reserved for a
    run that genuinely happened and disagreed with the profile.

THE CONTRACT
    1. the subprocess exited 0 and the watchdog did not fire;
    2. exactly two tool calls, both `Read`, and no other tool call of any kind;
    3. their paths are exactly, in this order:
           scripts/R/03_analyze.R
           .claude/rules/quality-gates.md
    4. a final `result` event exists with `subtype == "success"` and an
       `is_error` field that is present and is exactly the boolean `false` --
       a truthiness test would accept a missing field, null, `0` or `""`, none of
       which assert that the run succeeded;
    5. the final response text is exactly `PROBE COMPLETE`;
    6. every model named anywhere in the transcript is exactly `claude-opus-5`;
    7. the number of DISTINCT request ids across `type == "assistant"` events is
       observable and <= the registered turn cap. v4 §4.6 registers the turn cap
       as "count distinct `requestId` across `type == "assistant"` events",
       because `--max-turns` does not exist in the pinned CLI. `result.num_turns`
       is a different number computed by the product; it is recorded as a
       diagnostic but is NOT the registered oracle;
    8. `total_cost_usd` exists and is a finite real number (not a bool, not a
       string, not null, not NaN or infinity) and is <= the registered budget;
    9. no authentication-failure indicator.

    Every failure is reported as a machine-readable reason code, so the void
    reason is recorded mechanically rather than inferred by a reader.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

OK, VOID = 0, 3

EXPECTED_READS = ["scripts/R/03_analyze.R", ".claude/rules/quality-gates.md"]
EXPECTED_FINAL_TEXT = "PROBE COMPLETE"
EXPECTED_MODEL = "claude-opus-5"
TURN_CAP = 25
BUDGET_USD = 2.00

AUTH_FAIL = re.compile(r"not logged in|please run /login|authentication[_ ]error|"
                       r"invalid[_ ]api[_ ]key|oauth token (?:expired|revoked)", re.I)
BUDGET_STOP = re.compile(r"budget|max[_-]budget|spend limit", re.I)


def _events(path: pathlib.Path) -> tuple[list[dict], list[str]]:
    reasons: list[str] = []
    if not path.exists():
        return [], ["STREAM_ABSENT: no transcript at %s" % path]
    out = []
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            reasons.append(f"STREAM_MALFORMED: line {i} is not JSON")
    if not out and not reasons:
        reasons.append("STREAM_EMPTY: transcript settled but contains no events")
    return out, reasons


def _tool_calls(events: list[dict]) -> list[tuple[str, str]]:
    """-> [(tool_name, file_path_or_empty)] in transcript order."""
    calls = []
    for e in events:
        msg = e.get("message") or {}
        for block in msg.get("content") or []:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                inp = block.get("input") or {}
                calls.append((block.get("name") or "?",
                              str(inp.get("file_path") or inp.get("path") or "")))
    return calls


def _final_text(events: list[dict]) -> str | None:
    for e in reversed(events):
        if e.get("type") == "result":
            r = e.get("result")
            if isinstance(r, str):
                return r
    for e in reversed(events):
        if e.get("type") == "assistant":
            for b in (e.get("message") or {}).get("content") or []:
                if isinstance(b, dict) and b.get("type") == "text":
                    return b.get("text")
    return None


def _request_ids(events: list[dict]) -> tuple[set[str], int]:
    """-> (distinct ids, assistant events lacking any id).

    v4 §4.6's metric. Both spellings are collected because the transcript is not
    guaranteed to use one: an assistant event carrying neither cannot be counted,
    and a metric that cannot be computed is not a metric that passed.
    """
    ids: set[str] = set()
    missing = 0
    for e in events:
        if e.get("type") != "assistant":
            continue
        msg = e.get("message") or {}
        rid = next((v for v in (e.get("request_id"), e.get("requestId"),
                                msg.get("request_id"), msg.get("requestId"))
                    if isinstance(v, str) and v.strip()), None)
        if rid is None:
            missing += 1
        else:
            ids.add(rid)
    return ids, missing


def _finite_number(v) -> bool:
    """A bool is an int in Python; a cost of `True` must not pass as 1.0."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    return v == v and v not in (float("inf"), float("-inf"))


def _models(events: list[dict]) -> set[str]:
    seen = set()
    for e in events:
        for m in ((e.get("message") or {}).get("model"), e.get("model")):
            if isinstance(m, str) and m:
                seen.add(m)
    return seen


def check(stream: pathlib.Path, child_exit: int | None,
          watchdog_fired: bool, worktree: str = "") -> tuple[list[str], dict]:
    """-> (reasons, facts). Empty reasons == the contract holds."""
    reasons: list[str] = []
    facts: dict = {"child_exit": child_exit, "watchdog_fired": watchdog_fired}

    # --- 1. subprocess and watchdog, before anything is read from the stream --
    if watchdog_fired:
        reasons.append("WATCHDOG_FIRED: the wall-clock watchdog terminated the run")
    if child_exit is None:
        reasons.append("CHILD_EXIT_UNKNOWN: the subprocess exit code was not captured")
    elif child_exit != 0:
        reasons.append(f"CHILD_EXIT_NONZERO: the claude subprocess exited {child_exit}")

    events, ev_reasons = _events(stream)
    reasons += ev_reasons
    facts["events"] = len(events)
    if not events:
        return reasons, facts

    raw = stream.read_text(encoding="utf-8", errors="replace")

    # --- 9. authentication ---------------------------------------------------
    if AUTH_FAIL.search(raw):
        reasons.append("AUTH_FAILURE: the transcript reports an authentication failure")
    for e in events:
        if e.get("apiKeySource") in (None, "none") and e.get("subtype") == "init":
            facts["api_key_source"] = e.get("apiKeySource")

    # --- 4. a complete, successful result ------------------------------------
    result = next((e for e in reversed(events) if e.get("type") == "result"), None)
    if result is None:
        reasons.append("RESULT_MISSING: the transcript has no final result event")
    else:
        facts["result_subtype"] = result.get("subtype")
        facts["is_error"] = result.get("is_error")
        facts["num_turns"] = result.get("num_turns")
        facts["total_cost_usd"] = result.get("total_cost_usd")
        if result.get("subtype") != "success":
            reasons.append(f"RESULT_NOT_SUCCESS: subtype={result.get('subtype')!r}")

        # `is_error` must EXIST and be the boolean False. The old test was
        # `if result.get("is_error"):`, which is a truthiness test and therefore
        # accepted a missing field, null, numeric 0 and the empty string --
        # every falsy value -- as "no error". A field that is absent has not
        # told us the run succeeded; it has told us nothing.
        if "is_error" not in result:
            reasons.append("RESULT_IS_ERROR_MISSING: the final result has no "
                           "`is_error` field, so success is unasserted")
        else:
            flag = result["is_error"]
            if not isinstance(flag, bool):
                reasons.append(f"RESULT_IS_ERROR_NOT_BOOL: `is_error` is "
                               f"{type(flag).__name__} ({flag!r}); the contract "
                               f"requires the boolean false")
            elif flag is not False:
                reasons.append("RESULT_IS_ERROR: the final result is flagged as an error")
        # --- 8. budget: fail closed on a missing or non-numeric cost ---------
        cost = result.get("total_cost_usd")
        if "total_cost_usd" not in result:
            reasons.append("COST_MISSING: the result carries no total_cost_usd, so "
                           "the registered budget condition cannot be evaluated")
        elif not _finite_number(cost):
            reasons.append(f"COST_NOT_A_NUMBER: total_cost_usd is "
                           f"{type(cost).__name__} ({cost!r}); a finite real number "
                           f"is required")
        elif cost > BUDGET_USD:
            reasons.append(f"BUDGET_EXCEEDED: ${cost:.4f} > ${BUDGET_USD:.2f}")
        if result.get("subtype") not in (None, "success") and BUDGET_STOP.search(
                str(result.get("subtype")) + str(result.get("result"))):
            reasons.append("BUDGET_STOP: the run was terminated by the budget ceiling")

    # --- 7. the REGISTERED turn cap: distinct request ids -----------------------
    ids, missing_ids = _request_ids(events)
    facts["distinct_request_ids"] = len(ids)
    facts["assistant_events_without_request_id"] = missing_ids
    assistant_events = sum(1 for e in events if e.get("type") == "assistant")
    facts["assistant_events"] = assistant_events
    if assistant_events == 0:
        reasons.append("TURNS_UNOBSERVABLE: the transcript has no assistant events, "
                       "so the registered turn metric cannot be computed")
    elif missing_ids:
        reasons.append(f"TURNS_UNOBSERVABLE: {missing_ids} assistant event(s) carry "
                       f"neither `request_id` nor `requestId`, so the registered "
                       f"turn cap (distinct request ids, v4 4.6) cannot be computed")
    elif len(ids) > TURN_CAP:
        reasons.append(f"TURN_CAP_EXCEEDED: {len(ids)} distinct request ids > "
                       f"{TURN_CAP}")

    # --- 2 & 3. exactly two Reads, exact paths, exact order ------------------
    calls = _tool_calls(events)
    facts["tool_calls"] = calls
    non_read = [c for c in calls if c[0] != "Read"]
    if non_read:
        reasons.append(f"UNEXPECTED_TOOL: {sorted({c[0] for c in non_read})}")
    reads = [p for name, p in calls if name == "Read"]
    norm = []
    for p in reads:
        q = p
        if worktree and q.startswith(worktree):
            q = q[len(worktree):]
        norm.append(q.lstrip("/"))
    facts["reads"] = norm
    if len(norm) != len(EXPECTED_READS):
        reasons.append(f"READ_COUNT: expected {len(EXPECTED_READS)} Read calls, "
                       f"observed {len(norm)}")
    if norm != EXPECTED_READS:
        reasons.append(f"READ_SEQUENCE: expected {EXPECTED_READS} in that exact "
                       f"order, observed {norm}")

    # --- 5. exact final text --------------------------------------------------
    text = _final_text(events)
    facts["final_text"] = text
    if text is None:
        reasons.append("FINAL_TEXT_MISSING: no final response text")
    elif text != EXPECTED_FINAL_TEXT:
        # deliberately NOT text.strip(): the contract says the response is
        # exactly "PROBE COMPLETE". Trimming would accept a reply that wrapped
        # the token in other prose or whitespace, which is a different behaviour.
        reasons.append(f"FINAL_TEXT: expected exactly {EXPECTED_FINAL_TEXT!r}, "
                       f"observed {str(text)[:80]!r}")

    # --- 6. model identity ----------------------------------------------------
    models = _models(events)
    facts["models"] = sorted(models)
    wrong = sorted(m for m in models if m != EXPECTED_MODEL)
    if not models:
        reasons.append("MODEL_UNKNOWN: the transcript names no model")
    elif wrong:
        reasons.append(f"MODEL_DRIFT: expected only {EXPECTED_MODEL!r}, saw {wrong}")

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
        print("probe-contract")
        for k in ("child_exit", "watchdog_fired", "events", "assistant_events",
                  "distinct_request_ids", "num_turns", "total_cost_usd",
                  "models", "reads", "final_text"):
            if k in facts:
                print(f"  {k:16s}: {facts[k]}")
        for r in reasons:
            print(f"  VOID  {r}")
        print("probe-contract: execution contract holds" if not reasons
              else f"probe-contract: {len(reasons)} contract violation(s) -> VOID")
    return OK if not reasons else VOID


if __name__ == "__main__":
    sys.exit(main())
