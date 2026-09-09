#!/usr/bin/env python3
"""
scan_for_secrets.py — refuse to archive anything that may carry a token VALUE.

    python3 eval/scan_for_secrets.py <path> [<path> ...]
    python3 eval/scan_for_secrets.py --git-dir <repo> --rev <rev> [--rev <rev> ...]

Exit 0 = no high-confidence finding and no coverage failure.
Exit 1 = HALT. Only NAMES, object ids and a pattern class are printed;
**a matched value is never printed**, and no live environment is ever read.

WHY THIS GENERATION EXISTS
    The previous generation had three structural defects, each of which produced
    a misleading "clean" result rather than an error:

    1. `except OSError: continue` — an unreadable file was SILENTLY SKIPPED and
       still counted toward the reported "N file(s) scanned". Coverage was
       overstated by exactly the files that could not be examined.
    2. A compressed git `.bundle` was read with `read_text(errors="replace")`.
       Bundle payloads are zlib-compressed pack data, so a secret inside them is
       not visible as text. The scan reported "no likely secret value detected".
       **That result was never meaningful and must not be cited as a scan.**
    3. Any long opaque run HALTed on its own. Generated HTML and flattened
       filesystem path slugs tripped it constantly, which buries real findings
       in noise and trains the reader to dismiss the alarm.

    Scanning a repository's tip trees is also not scanning its history: a secret
    committed once and deleted remains in every reachable blob.

WHAT HALTS
    * a specific token signature anywhere in the RAW BYTES of any blob —
      `sk-ant-*`, a `CLAUDE_CODE_OAUTH_TOKEN=` assignment, a Bearer header, a JWT;
    * a long opaque value in CREDENTIAL CONTEXT — preceded by a
      token/key/secret/password/authorization/oauth-style name and an assignment
      separator. This runs on every blob regardless of how the blob is
      classified, so a visible-text or configuration-value credential is never
      hidden by the generated-asset classification;
    * a COVERAGE FAILURE — any discovered file or enumerated git object that
      could not be read. Unreadable is never "clean".

WHAT IS INFORMATIONAL
    A long opaque run with no credential context. Reported with a count and,
    where applicable, a generated-asset note. It does not halt on its own.
    The exclusions below are structural, never an allowlist of known strings:

        * a 64-character lowercase hex string — a sha256; the registry is full
          of them and a token is not 64 hex characters;
        * a run of fewer than 12 DISTINCT characters — divider rules and the
          like.

NON-UTF-8 BLOBS
    Reported separately, never skipped. Specific byte-pattern detection runs on
    the raw bytes, and printable ASCII runs are extracted and scanned as text.
    Contents are NEVER executed, imported, unmarshalled or deserialized.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

OK, HALT = 0, 1

# Specific token shapes. Applied to raw bytes, so they work on any blob.
SPECIFIC: list[tuple[str, re.Pattern[bytes]]] = [
    ("sk-ant",       re.compile(rb"sk-ant-[0-9A-Za-z._-]{10,}")),
    ("oauth-assign", re.compile(rb"CLAUDE_CODE_OAUTH_TOKEN\s*=\s*\S{8,}")),
    ("bearer",       re.compile(rb"[Bb]earer\s+[0-9A-Za-z._~+/-]{20,}")),
    ("jwt",          re.compile(rb"eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}")),
]

LONG = re.compile(r"(?<![0-9A-Za-z_./-])[0-9A-Za-z_-]{60,}(?![0-9A-Za-z_./-])")
HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")
MIN_DISTINCT = 12

# A long value HALTs when a credential-ish NAME and an assignment separator sit
# immediately before it. Deterministic: the name must be the last thing in the
# preceding window, not merely present somewhere nearby.
CREDENTIAL_CONTEXT = re.compile(
    r"(?:token|secret|passwo?rd|passwd|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|client[_-]?secret|credential|authorization|oauth|bearer|\bkey\b)"
    r"[\"']?\s*(?:[:=]|=>|::)\s*[\"'`]?\s*\Z",
    re.IGNORECASE,
)
CONTEXT_WINDOW = 64

# Generated/minified asset shapes. Used ONLY to annotate informational findings.
GENERATED_SUFFIX = {".html", ".htm", ".js", ".css", ".map", ".svg", ".min.js"}
PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{4,}")
BUNDLE_MAGIC = re.compile(rb"\A# v\d+ git bundle\r?\n")


class CoverageFailure(Exception):
    """Something discovered could not be read. Never silently skipped."""


def _looks_generated(name: str, text: str) -> bool:
    """Deterministic: a known generated suffix AND a very long line, or a data: URI."""
    suffix_hit = any(name.endswith(s) for s in GENERATED_SUFFIX)
    if not suffix_hit:
        return False
    longest = max((len(l) for l in text.split("\n")), default=0)
    return longest > 1000 or "data:" in text


def _is_bundle(raw: bytes) -> bool:
    return bool(BUNDLE_MAGIC.match(raw))


def _printable(raw: bytes) -> str:
    """Safely extracted printable runs. Nothing is executed or deserialized."""
    return "\n".join(m.group(0).decode("ascii") for m in PRINTABLE_RUN.finditer(raw))


def analyze(name: str, raw: bytes) -> tuple[set[str], int, bool]:
    """Return (halting labels, informational long-opaque count, is_utf8)."""
    halting: set[str] = set()

    # 1. Specific signatures on RAW BYTES — works for text and binary alike.
    for label, rx in SPECIFIC:
        if rx.search(raw):
            halting.add(label)

    # 2. Text view. Non-UTF-8 falls back to safely extracted printable runs.
    try:
        text = raw.decode("utf-8")
        is_utf8 = True
    except UnicodeDecodeError:
        text = _printable(raw)
        is_utf8 = False

    generated = _looks_generated(name, text)
    informational = 0
    for m in LONG.finditer(text):
        s = m.group(0)
        if HEX64.match(s) or len(set(s)) < MIN_DISTINCT:
            continue
        window = text[max(0, m.start() - CONTEXT_WINDOW):m.start()]
        if CREDENTIAL_CONTEXT.search(window):
            # Credential context halts regardless of generated-asset status, so a
            # configuration value is never hidden by the classification.
            halting.add("contextual-secret")
        else:
            informational += 1
    if informational and generated:
        pass  # annotated by the caller; still informational
    return halting, informational, is_utf8


class Report:
    def __init__(self) -> None:
        self.discovered = 0
        self.read_ok = 0
        self.read_failed: list[tuple[str, str]] = []
        self.total_bytes = 0
        self.utf8 = 0
        self.non_utf8: list[tuple[str, int]] = []
        self.halting: dict[str, set[str]] = {}
        self.informational: dict[str, int] = {}

    def add(self, name: str, raw: bytes) -> None:
        self.read_ok += 1
        self.total_bytes += len(raw)
        halting, info, is_utf8 = analyze(name, raw)
        if is_utf8:
            self.utf8 += 1
        else:
            self.non_utf8.append((name, len(raw)))
        if halting:
            self.halting[name] = halting
        if info:
            self.informational[name] = info

    @property
    def failed(self) -> bool:
        return bool(self.halting) or bool(self.read_failed)


def scan_files(paths: list[pathlib.Path], rep: Report) -> None:
    files: list[pathlib.Path] = []
    for p in paths:
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            files += sorted(q for q in p.rglob("*") if q.is_file())
        else:
            rep.discovered += 1
            rep.read_failed.append((str(p), "not a file or directory"))
    for f in files:
        rep.discovered += 1
        try:
            raw = f.read_bytes()
        except OSError as e:
            # A coverage failure, never a silent skip.
            rep.read_failed.append((str(f), type(e).__name__))
            continue
        if _is_bundle(raw):
            rep.read_failed.append(
                (str(f), "git bundle: compressed pack data cannot be scanned as text; "
                         "use --git-dir/--rev git-history mode"))
            continue
        rep.add(str(f), raw)


def git_blobs(git_dir: str, revs: list[str]) -> list[tuple[str, str]]:
    """Unique (oid, first path) for every blob reachable from revs. Deduped by oid."""
    r = subprocess.run(["git", "-C", git_dir, "rev-list", "--objects", *revs],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise CoverageFailure(f"git rev-list failed in {git_dir}")
    seen: dict[str, str] = {}
    order: list[str] = []
    for line in r.stdout.splitlines():
        parts = line.split(" ", 1)
        oid = parts[0]
        if oid not in seen:
            seen[oid] = parts[1] if len(parts) > 1 else ""
            order.append(oid)
    check = subprocess.run(["git", "-C", git_dir, "cat-file", "--batch-check"],
                           input="".join(o + "\n" for o in order),
                           capture_output=True, text=True)
    blobs: list[tuple[str, str]] = []
    for line in check.stdout.splitlines():
        f = line.split()
        if len(f) >= 3 and f[1] == "blob":
            blobs.append((f[0], seen.get(f[0], "")))
    return blobs


def scan_git(git_dir: str, revs: list[str], rep: Report,
             extra_oids: list[str] | None = None) -> None:
    blobs = git_blobs(git_dir, revs)
    for oid in (extra_oids or []):
        blobs.append((oid, "(explicitly supplied)"))
    for oid, path in blobs:
        rep.discovered += 1
        r = subprocess.run(["git", "-C", git_dir, "cat-file", "blob", oid],
                           capture_output=True)
        if r.returncode != 0:
            rep.read_failed.append((f"{oid} {path}".strip(), "git cat-file failed"))
            continue
        rep.add(f"{oid} {path}".strip(), r.stdout)


def emit(rep: Report) -> int:
    print("scan-for-secrets: coverage report (matched contents never printed)")
    print(f"    discovered                : {rep.discovered}")
    print(f"    successfully read         : {rep.read_ok}")
    print(f"    total bytes read          : {rep.total_bytes:,}")
    print(f"    UTF-8 text                : {rep.utf8}")
    print(f"    non-UTF-8                 : {len(rep.non_utf8)}")
    print(f"    unreadable / failed       : {len(rep.read_failed)}")
    print(f"    high-confidence findings  : {len(rep.halting)}")
    print(f"    informational (generated) : {len(rep.informational)}")
    for name, size in rep.non_utf8:
        print(f"    non-UTF-8: {name}  ({size:,} bytes; raw-byte + printable-string checks applied)")
    if rep.informational:
        total = sum(rep.informational.values())
        print(f"    informational long-opaque runs: {total} across "
              f"{len(rep.informational)} object(s); no credential context")
    if rep.read_failed:
        print("scan-for-secrets: HALT -- COVERAGE FAILURE, these were not scanned:")
        for name, why in rep.read_failed:
            print(f"    {name}   ({why})")
    if rep.halting:
        print("scan-for-secrets: HALT -- likely secret value(s) in:")
        for name, labels in sorted(rep.halting.items()):
            print(f"    {name}   (pattern class: {', '.join(sorted(labels))})")
    if not rep.failed:
        print("scan-for-secrets: no high-confidence finding and no coverage failure")
        return OK
    return HALT


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--git-dir")
    ap.add_argument("--rev", action="append", default=[])
    ap.add_argument("--oid", action="append", default=[])
    a = ap.parse_args()

    rep = Report()
    try:
        if a.git_dir:
            scan_git(a.git_dir, a.rev, rep, a.oid)
        if a.paths or not a.git_dir:
            scan_files([pathlib.Path(p) for p in (a.paths or ["."])], rep)
    except CoverageFailure as e:
        print(f"scan-for-secrets: HALT -- {e}", file=sys.stderr)
        return HALT
    return emit(rep)


if __name__ == "__main__":
    sys.exit(main())
