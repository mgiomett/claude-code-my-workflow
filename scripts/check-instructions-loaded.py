#!/usr/bin/env python3
"""
check-instructions-loaded.py — product-level oracle for rule scoping.

`check-rule-scoping.py` reimplements Claude Code's frontmatter predicate. A
reimplementation can drift from the binary it models. This script instead reads
what the harness itself reports: the **`InstructionsLoaded`** hook, which fires
"when a CLAUDE.md or `.claude/rules/*.md` file is loaded into context… at
session start and when files are lazily loaded during a session", carrying
`file_path`, `memory_type`, `load_reason` and `trigger_file_path`.

The linter is the fast pre-check. This is the oracle of record.

SETUP (one line in `.claude/settings.json`, temporary, for the test only):

    "InstructionsLoaded": [{"hooks": [{"type": "command",
      "command": "python3 \\"$CLAUDE_PROJECT_DIR\\"/scripts/check-instructions-loaded.py --record"}]}]

Then, in a FRESH session:

    1. (startup happens)
    2. Read scripts/R/03_analyze.R      <- a real tracked file, not a fixture
    3. exit the session
    4. python3 scripts/check-instructions-loaded.py --verify

WHY `scripts/R/03_analyze.R`
    It is tracked and it matches eight rules' `paths:` patterns at once, so the
    post-read assertion is a real set comparison rather than a single-rule
    smoke test.

ASYNCHRONY
    `InstructionsLoaded` fires asynchronously and can land after the tool result
    that triggered it. `--verify` therefore runs AFTER the session exits and
    waits for the log to stabilise (unchanged size for --settle seconds, up to
    --timeout). **A timeout is VOID, never a pass** — an empty log must not be
    read as "no rules loaded".

    python3 scripts/check-instructions-loaded.py --record     # hook mode
    python3 scripts/check-instructions-loaded.py --verify     # assertion mode
    python3 scripts/check-instructions-loaded.py --reset      # clear the log
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import time

REPO = pathlib.Path(__file__).resolve().parent.parent
LOG = REPO / ".claude" / "state" / "instructions-loaded.jsonl"

# Rules whose `paths:` match scripts/R/03_analyze.R. Verified against the
# frontmatter of every rule in .claude/rules/ at the time of writing.
EXPECTED_AFTER_R_READ = {
    "content-invariants.md",
    "inference-robustness.md",
    "knowledge-base-template.md",
    "orchestrator-research.md",
    "quality-gates.md",
    "r-code-conventions.md",
    "replication-protocol.md",
    "tikz-measurement.md",
}

# Rules with no `paths:`; they must appear at startup and nowhere else.
EXPECTED_AT_STARTUP = {
    "meta-governance.md",
    "orchestrator-protocol.md",
    "plan-first-workflow.md",
    "prompt-shaping.md",
    "session-logging.md",
}

# Must never appear: it is a reference now, read on demand by /review-paper.
MUST_NOT_APPEAR = {"cross-artifact-review.md"}


def record() -> int:
    """Hook mode: append the event. Never block, never fail the tool call."""
    try:
        payload = json.load(sys.stdin)
    except Exception:
        payload = {"_unparsed": True}
    payload["_recorded_at"] = time.time()
    try:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload) + "\n")
    except OSError:
        pass
    return 0


def _settled(path: pathlib.Path, settle: float, timeout: float) -> bool:
    """Wait until size stops changing. False on timeout (=> VOID)."""
    deadline = time.time() + timeout
    last, stable_since = -1, None
    while time.time() < deadline:
        size = path.stat().st_size if path.exists() else -1
        if size != last:
            last, stable_since = size, time.time()
        elif stable_since and time.time() - stable_since >= settle:
            return True
        time.sleep(0.25)
    return False


def _rule_events(events: list[dict]) -> list[dict]:
    """Keep only .claude/rules/*.md events. Drops CLAUDE.md, AutoMem, @includes."""
    out = []
    for e in events:
        fp = e.get("file_path") or ""
        if "/.claude/rules/" in fp and fp.endswith(".md"):
            out.append(e)
    return out


def verify(settle: float = 2.0, timeout: float = 30.0) -> int:
    if not LOG.exists():
        print("VOID: no event log. Was the InstructionsLoaded hook registered "
              "and a fresh session run?", file=sys.stderr)
        return 3
    if not _settled(LOG, settle, timeout):
        print(f"VOID: log still growing after {timeout}s. An unsettled log must "
              f"not be scored as a pass.", file=sys.stderr)
        return 3

    events = []
    for line in LOG.read_text(encoding="utf-8").splitlines():
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    rules = _rule_events(events)
    if not rules:
        print("VOID: log settled but contains zero .claude/rules/ events. "
              "Expected at least the unconditional set at startup.", file=sys.stderr)
        return 3

    lazy = {pathlib.Path(e["file_path"]).name for e in rules
            if e.get("load_reason") == "path_glob_match"}
    startup = {pathlib.Path(e["file_path"]).name for e in rules} - lazy

    fails = []
    if startup != EXPECTED_AT_STARTUP:
        fails.append(f"startup set mismatch\n     missing: {sorted(EXPECTED_AT_STARTUP - startup)}"
                     f"\n     unexpected: {sorted(startup - EXPECTED_AT_STARTUP)}")
    if not EXPECTED_AFTER_R_READ <= lazy:
        fails.append(f"after reading scripts/R/03_analyze.R, these path-scoped rules "
                     f"did not load: {sorted(EXPECTED_AFTER_R_READ - lazy)}")
    seen = startup | lazy
    if seen & MUST_NOT_APPEAR:
        fails.append(f"a moved reference still loads as a rule: "
                     f"{sorted(seen & MUST_NOT_APPEAR)}")

    print("check-instructions-loaded")
    print(f"  rule events        : {len(rules)}")
    print(f"  startup            : {sorted(startup)}")
    print(f"  path_glob_match    : {sorted(lazy)}")
    for f in fails:
        print(f"  FAIL  {f}")
    print("check-instructions-loaded: all checks pass" if not fails
          else f"check-instructions-loaded: {len(fails)} failure(s)")
    return 1 if fails else 0


def main() -> int:
    if "--record" in sys.argv:
        return record()
    if "--reset" in sys.argv:
        LOG.unlink(missing_ok=True)
        print(f"cleared {LOG}")
        return 0
    if "--verify" in sys.argv:
        return verify()
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main())
