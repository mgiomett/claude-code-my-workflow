#!/usr/bin/env python3
"""
rule_frontmatter.py — the one minimal YAML-frontmatter parser in this repo.

Two scripts used to parse frontmatter, differently, and the difference was a
real bug: `check-rule-scoping.py` kept its own regex parser that read

    paths: ["**"]

as the *string* `["**"]` rather than the one-element list `["**"]`. Because the
string is not equal to `"**"`, the S4 degenerate-universal-scope check never
fired on the inline form — a rule could declare a universal scope in inline
syntax and be reported as correctly scoped. `check-skill-integrity.py` already
had a parser that handled inline lists properly. Rather than fix one copy, both
now import this module.

WHAT IT SUPPORTS (deliberately not full YAML)
    key: "scalar"           -> str
    key: scalar             -> str
    key: true | false       -> bool
    key: ["a", "b"]         -> list[str]      (inline, quoted or bare)
    key: []                 -> []             (empty list, NOT a string)
    key:                    -> list[str]      (block list on following lines)
      - "a"
      - b

TYPE FIDELITY IS THE POINT
    A caller must be able to tell `paths: "scripts/**"` (a scalar — invalid,
    `paths` must be a list) from `paths: ["scripts/**"]` (a one-element list).
    Returning `str` for the first and `list` for the second is what makes that
    check possible, so callers must type-check rather than truth-check.

FRONTMATTER STATUS
    parse() returns a status, because "no frontmatter" and "frontmatter opened
    but never closed" are different failures and the second must not be
    silently treated as the first:

        ABSENT    the text does not begin with `---`
        UNCLOSED  it begins with `---` but has no closing `---` line
        OK        a well-formed block was found
"""

from __future__ import annotations

import re

ABSENT, UNCLOSED, OK = "absent", "unclosed", "ok"

_FM_RE = re.compile(r"\A---[ \t]*\n(.*?)\n---[ \t]*(?:\n|\Z)", re.DOTALL)
_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(.*)$")
_ITEM_RE = re.compile(r"^\s+-\s+(.*)$")


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        return s[1:-1]
    return s


def _inline_list(value: str) -> list[str]:
    """`["a", "b"]` / `[a, b]` / `[]` -> list. Assumes the brackets are present."""
    inner = value[1:-1].strip()
    if not inner:
        return []
    return [_unquote(part) for part in inner.split(",") if part.strip()]


def parse(text: str) -> tuple[str, dict[str, object], str]:
    """-> (status, frontmatter, body). frontmatter is {} unless status is OK."""
    if not text.startswith("---"):
        return ABSENT, {}, text
    m = _FM_RE.match(text)
    if not m:
        return UNCLOSED, {}, text
    raw, body = m.group(1), text[m.end():]
    lines = raw.splitlines()
    fm: dict[str, object] = {}

    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if line[:1] in (" ", "\t"):        # continuation; consumed by its key
            continue
        km = _KEY_RE.match(line)
        if not km:
            continue
        key, value = km.group(1), km.group(2).strip()

        if value.startswith("[") and value.endswith("]"):
            fm[key] = _inline_list(value)
        elif value in ("true", "false"):
            fm[key] = value == "true"
        elif value == "":
            items: list[str] = []
            while i < len(lines):
                im = _ITEM_RE.match(lines[i])
                if im:
                    items.append(_unquote(im.group(1)))
                    i += 1
                    continue
                if lines[i].strip() == "" or lines[i][:1] in (" ", "\t"):
                    i += 1                  # blank line or nested continuation
                    continue
                break
            fm[key] = items
        else:
            fm[key] = _unquote(value)
    return OK, fm, body


def parse_frontmatter(text: str) -> tuple[dict, str]:
    """Back-compat shim for callers that only want (frontmatter, body)."""
    _status, fm, body = parse(text)
    return fm, body
