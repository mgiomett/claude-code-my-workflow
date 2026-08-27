#!/usr/bin/env python3
"""
check-rule-scoping.py — verify that `.claude/rules/*.md` are scoped the way
Claude Code actually reads them.

`paths:` is the ONLY frontmatter key Claude Code consults. The shipped binary
does, in effect:

    if not frontmatter.paths:           -> load unconditionally
    patterns = [p[:-3] if p.endswith("/**") else p for p in paths if p]
    if not patterns or all(p == "**"):  -> load unconditionally
    else:                               -> load when a matching file is read

`globs:` and `alwaysApply:` are Cursor `.mdc` conventions. They are inert here:
a rule carrying only `globs:` loads on **every** session while looking scoped.

CHECKS
    S1  no rule contains `globs:` or `alwaysApply:`                    FAIL
    S2  a rule with no `paths:` is unconditional, and is allowed only
        if it is in UNCONDITIONAL_BY_DESIGN with a non-empty rationale  FAIL
    S3  a rule WITH `paths:` must parse to a non-empty list            FAIL
    S4  a degenerate universal scope (empty after stripping, or all
        `**`) loads unconditionally and is rejected                    FAIL
    S5  a pattern matching no current repo file                        WARN

S5 warns rather than fails on purpose: a rule may legitimately anticipate files
that do not exist yet (`R/**/*.R` in a repo with no package). An earlier draft
made this a failure, which would have failed r-package-conventions.md today.

    python3 scripts/check-rule-scoping.py          # exit 0 ok, 1 on FAIL
    python3 scripts/check-rule-scoping.py --json
"""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
RULES = REPO / ".claude" / "rules"
INERT_KEYS = ("globs:", "alwaysApply:")

# A rule with no `paths:` loads in every session. Each entry needs a reason
# that says why that is correct. Adding a file here is a deliberate act.
UNCONDITIONAL_BY_DESIGN: dict[str, str] = {
    "meta-governance.md":
        "Governs what may be committed to a template repo vs kept local. Applies "
        "before any file is touched, so it cannot be path-triggered.",
    "orchestrator-protocol.md":
        "Defines the fan-out/reduce/judge runtime that skills compose. Applies "
        "when a skill runs, which is not a file-read event.",
    "plan-first-workflow.md":
        "Decides whether to enter plan mode, i.e. before any file is read.",
    "prompt-shaping.md":
        "A standing habit applied to the incoming request itself, before tools.",
    "session-logging.md":
        "Triggers on session events (plan approval, corrections, wrap-up), not "
        "on file paths.",
}


def parse_paths(text: str) -> tuple[list[str] | None, bool]:
    """Return (paths, has_key). paths is None when the key is absent."""
    if not text.startswith("---"):
        return None, False
    end = text.find("\n---", 3)
    fm = text[3:end] if end > 0 else ""
    if not re.search(r"^paths:", fm, re.M):
        return None, False
    out, in_paths = [], False
    for line in fm.splitlines():
        m = re.match(r"^([A-Za-z_]+):\s*(.*)$", line)
        if m:
            in_paths = m.group(1) == "paths"
            if in_paths and m.group(2).strip():
                out.append(m.group(2).strip().strip("\"'"))
            continue
        if in_paths and line.strip().startswith("- "):
            out.append(line.strip()[2:].strip().strip("\"'"))
    return out, True


def _match(path: str, pattern: str) -> bool:
    """Glob-semantics match, where `**` spans zero or more path segments.

    `fnmatch` is wrong here: it treats `**` as a plain `*`, so
    `Slides/**/*.tex` would not match `Slides/HelloWorld.tex` and every
    top-level file would be reported as unmatched. `PurePosixPath.full_match`
    implements the `**` semantics picomatch uses.
    """
    try:
        return pathlib.PurePosixPath(path).full_match(pattern)
    except (AttributeError, ValueError):
        import fnmatch as _fn
        return _fn.fnmatch(path, pattern.replace("**/", ""))


def repo_files() -> list[str]:
    r = subprocess.run(["git", "-C", str(REPO), "ls-files"],
                       capture_output=True, text=True)
    return r.stdout.splitlines()


def main() -> int:
    files = repo_files()
    fails, warns, uncond = [], [], []

    for rule in sorted(RULES.glob("*.md")):
        name, text = rule.name, rule.read_text(encoding="utf-8")

        for key in INERT_KEYS:                                          # S1
            if re.search(rf"^{re.escape(key)}", text, re.M):
                fails.append(f"S1 {name}: contains inert `{key}` — Claude Code "
                             f"reads only `paths:`, so this does not scope anything")

        paths, has_key = parse_paths(text)

        if not has_key:                                                 # S2
            uncond.append(name)
            reason = UNCONDITIONAL_BY_DESIGN.get(name)
            if not reason or not reason.strip():
                fails.append(f"S2 {name}: no `paths:`, so it loads in every session, "
                             f"and it is not in UNCONDITIONAL_BY_DESIGN with a rationale")
            continue

        if not paths:                                                   # S3
            fails.append(f"S3 {name}: has `paths:` but it parses to an empty list")
            continue

        stripped = [p[:-3] if p.endswith("/**") else p for p in paths if p]
        if not stripped or all(p == "**" for p in stripped):            # S4
            uncond.append(name)
            fails.append(f"S4 {name}: `paths: {paths}` is a universal scope — "
                         f"Claude Code loads it unconditionally despite looking scoped")
            continue

        for pat in paths:                                               # S5
            if not any(_match(f, pat) for f in files):
                warns.append(f"S5 {name}: pattern {pat!r} matches no tracked file "
                             f"(fine if the files are not created yet)")

    for orphan in sorted(set(UNCONDITIONAL_BY_DESIGN) - set(uncond)):
        fails.append(f"S2 {orphan}: listed in UNCONDITIONAL_BY_DESIGN but it is "
                     f"path-scoped or absent — remove the stale entry")

    if "--json" in sys.argv:
        print(json.dumps({"unconditional": sorted(uncond),
                          "fails": fails, "warns": warns}, indent=1))
        return 1 if fails else 0

    print("check-rule-scoping")
    print(f"  rules scanned      : {len(list(RULES.glob('*.md')))}")
    print(f"  unconditional      : {len(uncond)}  {sorted(uncond)}")
    for w in warns:
        print(f"  WARN  {w}")
    for f in fails:
        print(f"  FAIL  {f}")
    print("check-rule-scoping: all checks pass" if not fails
          else f"check-rule-scoping: {len(fails)} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
