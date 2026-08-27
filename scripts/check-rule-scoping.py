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
        if the SELECTED PROFILE lists it with a non-empty rationale      FAIL
    S3  a rule WITH `paths:` must parse to a non-empty list            FAIL
    S4  a degenerate universal scope (empty after stripping, or all
        `**`) loads unconditionally and is rejected                    FAIL
    S5  a pattern matching no current repo file                        WARN

S5 warns rather than fails on purpose: a rule may legitimately anticipate files
that do not exist yet (`R/**/*.R` in a repo with no package). An earlier draft
made this a failure, which would have failed r-package-conventions.md today.

PROFILE-DRIVEN ALLOWLIST
    The unconditional allowlist and its rationales come from an external JSON
    profile, not from constants in this file. An earlier version hardcoded
    production's five rules, which would have rejected the X1 treatment **by
    construction** — the treatment makes `meta-governance.md` path-scoped, so it
    must *not* be on the allowlist in that arm.

    **This checker is byte-identical across arms. Only `--profile` differs.**
    Profile schema: see `scripts/check-instructions-loaded.py`; this script reads
    only the `unconditional` map.

    python3 scripts/check-rule-scoping.py                       # production profile
    python3 scripts/check-rule-scoping.py --profile eval/profiles/x1-treatment.json
    python3 scripts/check-rule-scoping.py --json
"""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_PROFILE = REPO / "eval" / "profiles" / "production.json"
INERT_KEYS = ("globs:", "alwaysApply:")


def load_unconditional(profile_path: pathlib.Path) -> dict[str, str]:
    """The allowlist + rationales, from the profile. Never hardcoded."""
    data = json.loads(profile_path.read_text(encoding="utf-8"))
    unc = data.get("unconditional")
    if not isinstance(unc, dict):
        raise SystemExit(f"profile {profile_path}: `unconditional` must be an object")
    for name, rat in unc.items():
        if not isinstance(rat, str) or not rat.strip():
            raise SystemExit(f"profile {profile_path}: unconditional[{name}] "
                             f"needs a non-empty rationale")
    return unc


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
    argv = sys.argv[1:]
    profile_path = pathlib.Path(DEFAULT_PROFILE)
    rules_dir = REPO / ".claude" / "rules"
    if "--profile" in argv:
        profile_path = pathlib.Path(argv[argv.index("--profile") + 1])
    if "--rules-dir" in argv:
        rules_dir = pathlib.Path(argv[argv.index("--rules-dir") + 1])
    allow = load_unconditional(profile_path)

    files = repo_files()
    fails, warns, uncond = [], [], []

    for rule in sorted(rules_dir.glob("*.md")):
        name, text = rule.name, rule.read_text(encoding="utf-8")

        for key in INERT_KEYS:                                          # S1
            if re.search(rf"^{re.escape(key)}", text, re.M):
                fails.append(f"S1 {name}: contains inert `{key}` — Claude Code "
                             f"reads only `paths:`, so this does not scope anything")

        paths, has_key = parse_paths(text)

        if not has_key:                                                 # S2
            uncond.append(name)
            reason = allow.get(name)
            if not reason or not reason.strip():
                fails.append(f"S2 {name}: no `paths:`, so it loads in every session, "
                             f"and profile {profile_path.name} does not allow it "
                             f"with a rationale")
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

    for orphan in sorted(set(allow) - set(uncond)):
        fails.append(f"S2 {orphan}: allowed as unconditional by profile "
                     f"{profile_path.name} but it is path-scoped or absent — "
                     f"the profile is stale for this tree")

    if "--json" in sys.argv:
        print(json.dumps({"unconditional": sorted(uncond),
                          "fails": fails, "warns": warns}, indent=1))
        return 1 if fails else 0

    print("check-rule-scoping")
    print(f"  profile            : {profile_path.name}")
    print(f"  rules scanned      : {len(list(rules_dir.glob('*.md')))}")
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
