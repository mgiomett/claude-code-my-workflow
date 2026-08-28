#!/usr/bin/env python3
"""
corrected_preflight_v2_receipt.py — attempt manifests and the corrected-preflight
PASS receipt.

    python3 eval/corrected_preflight_v2_receipt.py manifest --attempt DIR
    python3 eval/corrected_preflight_v2_receipt.py write --attempts D1 D2 \
        --worktree WT --out RECEIPT
    python3 eval/corrected_preflight_v2_receipt.py verify --receipt R --worktree WT

Exit 0 = success. Exit 1 = refused/invalid. Exit 3 = VOID.

ATTEMPT HASH — defined, not gestured at
    An attempt's identity is the SHA-256 of its **canonical manifest**:

      * one entry per artifact in the attempt directory;
      * each entry records the POSIX **relative path**, **byte count** and
        **SHA-256**;
      * entries sorted **bytewise by relative path** (`sort(key=path.encode())`),
        not by locale;
      * the manifest **excludes itself**, so the hash is not circular;
      * serialised as UTF-8 JSON with `sort_keys=True`,
        `separators=(",", ":")`, `ensure_ascii=True`, and a single trailing
        newline — documented here because a manifest whose serialisation is
        unspecified cannot be re-derived by an auditor;
      * written atomically (temp file in the same directory, then `os.replace`).

    Generate it only once the attempt is complete and will receive no further
    mutation: a manifest of a still-changing directory describes nothing.

THE RECEIPT
    Written only after **two** consecutive valid PASS calls and a final identity
    revalidation, and only to `CORRECTED-PREFLIGHT-V2-PASS-RECEIPT.json`. It is
    never written into the original production receipt path and never named
    `PASS-RECEIPT.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys

OK, REFUSED, VOID = 0, 1, 3
REPO = pathlib.Path(__file__).resolve().parent.parent
# NOT Path.home(): the runner exports a fresh HOME per call for isolation, so a
# HOME-relative lookup would resolve into the temp dir and silently hash nothing.
# The archive is a sibling of this repository; $CLAUDE_AUDIT_ARCHIVE overrides.
ARCHIVE = pathlib.Path(os.environ.get("CLAUDE_AUDIT_ARCHIVE",
                                      REPO.parent / "claude-code-audit-archive"))

MANIFEST_NAME = "ATTEMPT-MANIFEST.json"
RECEIPT_NAME = "CORRECTED-PREFLIGHT-V2-PASS-RECEIPT.json"
RECEIPT_SCHEMA_VERSION = "1.0.0"
FORBIDDEN_RECEIPT_NAMES = {"PASS-RECEIPT.json"}

CORRECTED_PROFILE = REPO / "eval" / "profiles" / "corrected-preflight-v2.json"
SOURCE_PROFILE = REPO / "eval" / "profiles" / "production.json"
DESIGN_INPUT = ARCHIVE / "design-inputs/corrected-preflight-v2/corrected-preflight-v2.profile.json"
DERIVATION = ARCHIVE / "design-inputs/corrected-preflight-v2/derivation.json"
AMENDMENT3 = (ARCHIVE / "prereg/amendments"
              / "2026-08-28_execution-amendment-3-corrected-preflight-v2-profile.md")
PIN = REPO / "eval" / "execution_pin.json"
SETTINGS = REPO / "eval" / "settings.eval.json"

# Registered constants from execution amendment 3.
EXPECTED_PROFILE_SHA = "6f80cf6d82f77aaae146e3c8e16ebaae0f5a54d9c7618305301d8add8eb48109"
EXPECTED_SOURCE_SHA = "71be2c23530de7ded69b8eb45c8fdac9ec002d2c74e92cffe4b0920dc5b10a49"
EXPECTED_DERIVATION_SHA = "8e1f1117262e355d9c85eb9b0ba9eddcc81a2be5a0425ab655c0381619a93ef8"
EXPECTED_AMENDMENT3_SHA = "dfb430397cc84d06a53b2feea622884d855f9446771ecae676a2b08f22fda751"
EXPECTED_PROMPT_SHA = "a1544693302621f8525ad5633bcd31208c6dde533506b5cda38133b5ec3d8fee"

sys.path.insert(0, str(REPO / "eval"))


def sha_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha_file(p: pathlib.Path) -> str | None:
    return sha_bytes(pathlib.Path(p).read_bytes()) if pathlib.Path(p).is_file() else None


def canonical_dump(obj) -> bytes:
    """The one serialisation used for manifests and receipts."""
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True) + "\n").encode("utf-8")


def atomic_write(path: pathlib.Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


# ---- attempt manifest --------------------------------------------------------

def build_manifest(attempt: pathlib.Path) -> dict:
    entries = []
    for p in attempt.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(attempt).as_posix()
        if rel == MANIFEST_NAME:                     # exclude itself
            continue
        entries.append({"path": rel, "bytes": p.stat().st_size,
                        "sha256": sha_bytes(p.read_bytes())})
    entries.sort(key=lambda e: e["path"].encode("utf-8"))   # bytewise
    return {"manifest_schema_version": "1.0.0",
            "serialisation": "utf-8 json, sort_keys=True, separators=(',',':'), "
                             "ensure_ascii=True, single trailing newline",
            "ordering": "bytewise by relative path",
            "excludes": MANIFEST_NAME,
            "attempt": attempt.name,
            "entry_count": len(entries),
            "entries": entries}


def write_manifest(attempt: pathlib.Path) -> tuple[pathlib.Path, str]:
    data = canonical_dump(build_manifest(attempt))
    path = attempt / MANIFEST_NAME
    atomic_write(path, data)
    return path, sha_bytes(data)


def verify_manifest(attempt: pathlib.Path) -> list[str]:
    """Recompute and compare. Any mutation, addition or deletion is caught."""
    path = attempt / MANIFEST_NAME
    if not path.is_file():
        return [f"MANIFEST_ABSENT: {attempt.name}"]
    stored_bytes = path.read_bytes()
    try:
        stored = json.loads(stored_bytes)
    except json.JSONDecodeError as e:
        return [f"MANIFEST_MALFORMED: {attempt.name}: {e}"]
    fresh = build_manifest(attempt)
    problems = []
    s = {e["path"]: (e["bytes"], e["sha256"]) for e in stored.get("entries", [])}
    f = {e["path"]: (e["bytes"], e["sha256"]) for e in fresh["entries"]}
    for k in sorted(set(s) | set(f)):
        if k not in f:
            problems.append(f"MANIFEST_DELETED: {attempt.name}/{k}")
        elif k not in s:
            problems.append(f"MANIFEST_ADDED: {attempt.name}/{k}")
        elif s[k] != f[k]:
            problems.append(f"MANIFEST_MUTATED: {attempt.name}/{k}")
    if not problems and canonical_dump(fresh) != stored_bytes:
        problems.append(f"MANIFEST_SERIALISATION: {attempt.name} does not re-derive")
    return problems


# ---- identities --------------------------------------------------------------

def runtime_identities() -> dict:
    import probe_gate, corrected_preflight_v2_runtime as cpr
    return {"verifier_identity": probe_gate.verifier_identity(),
            "production_runtime_identity": probe_gate.runtime_identity(),
            "corrected_preflight_runtime_identity": cpr.observed()}


def design_identities() -> dict:
    pin = json.loads(PIN.read_text()) if PIN.is_file() else {}
    return {
        "prompt_sha256": EXPECTED_PROMPT_SHA,
        "corrected_profile_sha256": sha_file(CORRECTED_PROFILE),
        "source_production_profile_sha256": sha_file(SOURCE_PROFILE),
        "derivation_record_sha256": sha_file(DERIVATION),
        "amendment_3_sha256": sha_file(AMENDMENT3),
        "canonical_settings_sha256": sha_file(SETTINGS),
        "claude_version": pin.get("claude_version_number"),
        "claude_executable_sha256": pin.get("sha256"),
        "model": pin.get("model_pin"),
        "effort": pin.get("effort_pin"),
    }


def check_design_constants(d: dict) -> list[str]:
    exp = {"corrected_profile_sha256": EXPECTED_PROFILE_SHA,
           "source_production_profile_sha256": EXPECTED_SOURCE_SHA,
           "derivation_record_sha256": EXPECTED_DERIVATION_SHA,
           "amendment_3_sha256": EXPECTED_AMENDMENT3_SHA}
    return [f"DESIGN_DRIFT: {k} is {str(d.get(k))[:16]}..., registered {v[:16]}..."
            for k, v in exp.items() if d.get(k) != v]


# ---- receipt -----------------------------------------------------------------

def build_receipt(attempts: list[pathlib.Path], worktree: pathlib.Path) -> dict:
    if len(attempts) != 2:
        raise SystemExit(f"REFUSED: a receipt binds exactly two attempts, got {len(attempts)}")
    per = []
    for a in attempts:
        _p, mh = write_manifest(a)
        obs = a / "verifier-output.txt"
        per.append({
            "attempt": a.name,
            "attempt_manifest_sha256": mh,
            "instructions_loaded_sha256": sha_file(a / "instructions-loaded.jsonl"),
            "verifier_evidence_sha256": sha_file(obs),
            "observed_sets": json.loads((a / "observed-sets.json").read_text()),
        })
    head = subprocess.run(["git", "-C", str(worktree), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    return {"receipt_schema_version": RECEIPT_SCHEMA_VERSION,
            "receipt_type": "corrected-preflight-v2",
            "confirmatory_preflight": True,
            "note": ("Validates the rule-loading instrument only. It is NOT "
                     "evidence that X1 works, and cannot be produced from "
                     "exploratory or original production artifacts."),
            "attempts": per, "worktree_commit": head,
            **design_identities(), **runtime_identities()}


def write_receipt(attempts, worktree, out: pathlib.Path) -> int:
    if out.name in FORBIDDEN_RECEIPT_NAMES or out.name != RECEIPT_NAME:
        print(f"REFUSED: a corrected preflight may write only {RECEIPT_NAME}, "
              f"never {out.name}", file=sys.stderr)
        return REFUSED
    r = build_receipt(attempts, worktree)
    drift = check_design_constants(r)
    if drift:
        for d in drift:
            print(f"VOID: {d}", file=sys.stderr)
        return VOID
    atomic_write(out, canonical_dump(r))
    print(f"  wrote {out}")
    return OK


def verify_receipt(receipt: pathlib.Path, worktree: pathlib.Path) -> list[str]:
    if receipt.name != RECEIPT_NAME:
        return [f"RECEIPT_NAME: only {RECEIPT_NAME} is accepted, got {receipt.name}"]
    try:
        r = json.loads(receipt.read_bytes())
    except (OSError, json.JSONDecodeError) as e:
        return [f"RECEIPT_MALFORMED: {e}"]
    problems: list[str] = []
    if r.get("receipt_schema_version") != RECEIPT_SCHEMA_VERSION:
        problems.append(f"RECEIPT_SCHEMA: {r.get('receipt_schema_version')!r}")
    if r.get("receipt_type") != "corrected-preflight-v2":
        problems.append(f"RECEIPT_TYPE: {r.get('receipt_type')!r} -- exploratory and "
                        f"original production artifacts are not accepted")
    atts = r.get("attempts")
    if not isinstance(atts, list) or len(atts) != 2:
        problems.append(f"RECEIPT_ATTEMPT_COUNT: exactly two required, got "
                        f"{len(atts) if isinstance(atts, list) else type(atts).__name__}")
        atts = []

    fresh = {**design_identities(), **runtime_identities()}
    required = set(fresh) | {"receipt_schema_version", "receipt_type", "attempts",
                             "worktree_commit", "confirmatory_preflight", "note"}
    for k in sorted(required - set(r)):
        problems.append(f"RECEIPT_FIELD_MISSING: {k}")
    for k in sorted(set(r) - required):
        problems.append(f"RECEIPT_FIELD_EXTRA: {k}")
    for k in sorted(set(fresh) & set(r)):
        if r[k] != fresh[k]:
            problems.append(f"RECEIPT_STALE: {k} no longer matches the live value")
    problems += check_design_constants(r)

    head = subprocess.run(["git", "-C", str(worktree), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    if r.get("worktree_commit") != head:
        problems.append("RECEIPT_STALE: worktree_commit no longer matches")

    root = receipt.parent
    for a in atts:
        d = root / str(a.get("attempt", ""))
        if not d.is_dir():
            problems.append(f"ATTEMPT_ABSENT: {a.get('attempt')}")
            continue
        problems += verify_manifest(d)
        m = (d / MANIFEST_NAME)
        if m.is_file() and sha_bytes(m.read_bytes()) != a.get("attempt_manifest_sha256"):
            problems.append(f"ATTEMPT_MANIFEST_SHA: {d.name} no longer matches the receipt")
        for key, rel in (("instructions_loaded_sha256", "instructions-loaded.jsonl"),
                         ("verifier_evidence_sha256", "verifier-output.txt")):
            if sha_file(d / rel) != a.get(key):
                problems.append(f"ATTEMPT_ARTIFACT_SHA: {d.name}/{rel}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["manifest", "write", "verify"])
    ap.add_argument("--attempt", default=None)
    ap.add_argument("--attempts", nargs="*", default=[])
    ap.add_argument("--worktree", default=".")
    ap.add_argument("--out", default=None)
    ap.add_argument("--receipt", default=None)
    a = ap.parse_args()

    if a.action == "manifest":
        p, h = write_manifest(pathlib.Path(a.attempt))
        print(f"  {p}  sha256={h}")
        return OK
    if a.action == "write":
        return write_receipt([pathlib.Path(x) for x in a.attempts],
                             pathlib.Path(a.worktree), pathlib.Path(a.out))
    problems = verify_receipt(pathlib.Path(a.receipt), pathlib.Path(a.worktree))
    print("corrected-preflight-v2-receipt: valid" if not problems
          else "corrected-preflight-v2-receipt: INVALID")
    for p in problems:
        print(f"  REJECT  {p}")
    return OK if not problems else REFUSED


if __name__ == "__main__":
    sys.exit(main())
