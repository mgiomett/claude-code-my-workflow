#!/usr/bin/env python3
"""
scan_for_secrets.py — refuse to archive anything that may carry a token VALUE.

    python3 eval/scan_for_secrets.py <path> [<path> ...]

Exit 0 = nothing detected. Exit 1 = HALT; only the affected FILENAMES and a
pattern class are printed. **A matched value is never printed, and no live
environment is ever read** -- the scanner works on files alone.

WHAT COUNTS AS A HIT
    Specific token shapes always halt: `sk-ant-*`, a `CLAUDE_CODE_OAUTH_TOKEN=`
    assignment with a value, a Bearer header, a JWT.

    A generic "long opaque string" rule also runs, minus two classes that are
    provably not secrets and would otherwise bury real hits in noise:

        * a 64-character lowercase hex string -- a sha256. These are the point
          of the registry; a token is not 64 hex characters.
        * a run of fewer than 12 DISTINCT characters -- in practice the
          `# ------------` divider rules in source files. A credential with
          eleven distinct characters over sixty positions does not occur.

    Both exclusions are structural, not an allowlist of known strings, so they
    cannot be used to sneak a real value past the scan.
"""
from __future__ import annotations
import pathlib, re, sys

SPECIFIC = [
    ("sk-ant",        re.compile(r"sk-ant-[0-9A-Za-z._-]{10,}")),
    ("oauth-assign",  re.compile(r"CLAUDE_CODE_OAUTH_TOKEN\s*=\s*\S{8,}")),
    ("bearer",        re.compile(r"[Bb]earer\s+[0-9A-Za-z._~+/-]{20,}")),
    ("jwt",           re.compile(r"eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}")),
]
LONG = re.compile(r"(?<![0-9A-Za-z_./-])[0-9A-Za-z_-]{60,}(?![0-9A-Za-z_./-])")
HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")
MIN_DISTINCT = 12


def scan(paths: list[pathlib.Path]) -> dict[str, set[str]]:
    files: list[pathlib.Path] = []
    for p in paths:
        files += [p] if p.is_file() else sorted(q for q in p.rglob("*") if q.is_file())
    hits: dict[str, set[str]] = {}
    for f in files:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for label, rx in SPECIFIC:
            if rx.search(text):
                hits.setdefault(str(f), set()).add(label)
        for m in LONG.finditer(text):
            s = m.group(0)
            if HEX64.match(s) or len(set(s)) < MIN_DISTINCT:
                continue
            hits.setdefault(str(f), set()).add("long-opaque")
    return hits, len(files)


def main() -> int:
    paths = [pathlib.Path(a) for a in sys.argv[1:]] or [pathlib.Path(".")]
    hits, n = scan(paths)
    print(f"scan-for-secrets: {n} file(s) scanned; matched contents never printed")
    if not hits:
        print("scan-for-secrets: no likely secret value detected")
        return 0
    print("scan-for-secrets: HALT -- likely secret value(s) in:")
    for f, labels in sorted(hits.items()):
        print(f"    {f}   (pattern class: {', '.join(sorted(labels))})")
    return 1


if __name__ == "__main__":
    sys.exit(main())
