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
    S0  frontmatter that opens with `---` but never closes             FAIL
    S1  no rule contains `globs:` or `alwaysApply:`                    FAIL
    S2  a rule with no `paths:` is unconditional, and is allowed only
        if the SELECTED PROFILE lists it with a non-empty rationale      FAIL
    S3  a rule WITH `paths:` must parse to a non-empty LIST — a scalar
        (`paths: "scripts/**"`) and an empty list are both rejected     FAIL
    S4  a degenerate universal scope (empty after stripping, or all
        `**`) loads unconditionally and is rejected                    FAIL
    S5  a pattern matching no current repo file                        WARN
    S6  a rule the profile declares in `expected_paths` must carry
        EXACTLY that set of patterns — no missing, extra, duplicated
        or substituted pattern (order ignored)                         FAIL

S6 exists because S2/S3/S4 only ever asked whether a rule had *some* non-empty
scope. The X1 treatment is a specific NINE-pattern scope on
`meta-governance.md`; a two-pattern fixture satisfied every earlier check and
was accepted as "the treatment". It is not.

FRONTMATTER PARSING
    Parsing is delegated to `scripts/rule_frontmatter.py`, the single parser in
    this repo. This script previously carried its own regex parser that read the
    inline form `paths: ["**"]` as the *string* `["**"]`; since that string is
    not `"**"`, S4 never fired on the inline syntax and a universally-scoped
    rule passed as correctly scoped. Both syntaxes now parse to the same list.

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

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import eval_profile  # noqa: E402  (needs the path above)
import rule_frontmatter  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_PROFILE = REPO / "eval" / "profiles" / "production.json"
INERT_KEYS = ("globs:", "alwaysApply:")


def load_profile(profile_path: pathlib.Path, worktree: pathlib.Path) -> dict:
    """Full validation via the shared module — the same one
    `check-instructions-loaded.py` uses, so a profile cannot be valid for one
    instrument and malformed for the other. A malformed profile exits 3 (Void)
    with a diagnostic; it never raises."""
    return eval_profile.load(profile_path, worktree)


def parse_paths(text: str) -> tuple[object, str]:
    """-> (value, status).

    status is one of:
        "unclosed"  frontmatter opened but never closed          -> S0
        "absent"    no frontmatter, or no `paths:` key           -> S2
        "present"   `paths:` exists; `value` carries its type    -> S3/S4/S5

    `value` keeps its parsed type on purpose: a scalar `paths: "scripts/**"`
    comes back as `str` and must fail S3, while `paths: ["scripts/**"]` comes
    back as a one-element `list` and proceeds.
    """
    status, fm, _ = rule_frontmatter.parse(text)
    if status == rule_frontmatter.UNCLOSED:
        return None, "unclosed"
    if status == rule_frontmatter.ABSENT or "paths" not in fm:
        return None, "absent"
    return fm["paths"], "present"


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
    try:
        profile = load_profile(profile_path, REPO)
    except eval_profile.Void as e:
        print(f"VOID: {e}", file=sys.stderr)
        return 3
    allow = profile["unconditional"]
    expected_paths = profile["expected_paths"]

    files = repo_files()
    fails, warns, uncond = [], [], []

    for rule in sorted(rules_dir.glob("*.md")):
        name, text = rule.name, rule.read_text(encoding="utf-8")

        for key in INERT_KEYS:                                          # S1
            if re.search(rf"^{re.escape(key)}", text, re.M):
                fails.append(f"S1 {name}: contains inert `{key}` — Claude Code "
                             f"reads only `paths:`, so this does not scope anything")

        paths, status = parse_paths(text)

        if status == "unclosed":                                        # S0
            fails.append(f"S0 {name}: frontmatter opens with `---` but never closes, "
                         f"so Claude Code parses no `paths:` at all and the rule "
                         f"loads unconditionally")
            continue

        if status == "absent":                                          # S2
            uncond.append(name)
            reason = allow.get(name)
            if not reason or not reason.strip():
                fails.append(f"S2 {name}: no `paths:`, so it loads in every session, "
                             f"and profile {profile_path.name} does not allow it "
                             f"with a rationale")
            continue

        if not isinstance(paths, list):                                 # S3 (scalar)
            fails.append(f"S3 {name}: `paths:` is {type(paths).__name__} "
                         f"({paths!r}), but it must be a list")
            continue

        if not paths:                                                   # S3 (empty)
            fails.append(f"S3 {name}: has `paths:` but it parses to an empty list")
            continue

        stripped = [p[:-3] if p.endswith("/**") else p for p in paths if p]
        if not stripped or all(p == "**" for p in stripped):            # S4
            uncond.append(name)
            fails.append(f"S4 {name}: `paths: {paths}` is a universal scope — "
                         f"Claude Code loads it unconditionally despite looking scoped")
            continue

        if name in expected_paths:                                      # S6
            want, got = expected_paths[name], list(paths)
            dupes = sorted({x for x in got if got.count(x) > 1})
            if dupes:
                fails.append(f"S6 {name}: duplicate pattern(s) {dupes} in `paths:`")
            if set(got) != set(want):
                fails.append(
                    f"S6 {name}: `paths:` is not the registered treatment scope"
                    f"\n        missing: {sorted(set(want) - set(got))}"
                    f"\n        extra:   {sorted(set(got) - set(want))}"
                    f"\n        (order is ignored; set equality is required — "
                    f"{len(want)} pattern(s) expected, {len(set(got))} distinct found)")

        for pat in paths:                                               # S5
            if not any(_match(f, pat) for f in files):
                warns.append(f"S5 {name}: pattern {pat!r} matches no tracked file "
                             f"(fine if the files are not created yet)")

    # S6 presence: a rule the profile pins with `expected_paths` must EXIST in
    # the scanned directory. S6 previously fired only when the loop happened to
    # encounter the rule, so a tree that simply omitted `meta-governance.md`
    # passed the treatment profile — the strongest possible failure of the
    # treatment (the rule is not there at all) scored as success.
    # `rules_dir` is the scanned directory, which is `--rules-dir` when given;
    # it must never fall back to the repo's own .claude/rules/.
    for pinned in sorted(expected_paths):
        if not (rules_dir / pinned).is_file():
            fails.append(
                f"S6 {pinned}: profile {profile_path.name} pins an exact scope for "
                f"this rule, but the file is ABSENT from {rules_dir} — a tree "
                f"missing the treatment-owned rule is not the treatment")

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
    for r, pats in sorted(expected_paths.items()):
        print(f"  exact scope [{r}] : {len(pats)} registered pattern(s)")
    for w in warns:
        print(f"  WARN  {w}")
    for f in fails:
        print(f"  FAIL  {f}")
    print("check-rule-scoping: all checks pass" if not fails
          else f"check-rule-scoping: {len(fails)} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
