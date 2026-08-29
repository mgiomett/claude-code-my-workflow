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
import re
import subprocess
import sys

OK, REFUSED, VOID = 0, 1, 3
REPO = pathlib.Path(__file__).resolve().parent.parent
# NOT Path.home(): the runner exports a fresh HOME per call for isolation, so a
# HOME-relative lookup would resolve into the temp dir and silently hash nothing.
# The archive is a sibling of this repository; $CLAUDE_AUDIT_ARCHIVE overrides.
sys.path.insert(0, str(REPO / "eval"))
import corrected_preflight_v2_design as CPD  # noqa: E402
ARCHIVE = CPD.archive_root()   # refuses CLAUDE_AUDIT_ARCHIVE outside test mode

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
    if not isinstance(stored, dict) or not isinstance(stored.get("entries"), list):
        return [f"MANIFEST_SCHEMA: {attempt.name} is not a manifest object with an "
                f"entries list"]
    for e in stored["entries"]:
        if not (isinstance(e, dict) and isinstance(e.get("path"), str)
                and isinstance(e.get("bytes"), int) and isinstance(e.get("sha256"), str)):
            return [f"MANIFEST_SCHEMA: {attempt.name} has a malformed entry"]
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

ATTEMPT_FIELDS = {"attempt", "attempt_manifest_sha256", "instructions_loaded_sha256",
                  "verifier_evidence_sha256", "observed_sets"}
CANONICAL_ATTEMPTS = ["attempt-001", "attempt-002"]
CLAIM_NAME = "CPF2-CLAIMED"
COMPLETE_MARKER = "PREFLIGHT-COMPLETE"
COMPLETE_TEXT = "corrected-preflight-v2 PASSED with 2 consecutive valid calls.\n"
RECEIPT_NOTE = ("Validates the rule-loading instrument only. It is NOT "
                "evidence that X1 works, and cannot be produced from "
                "exploratory or original production artifacts.")
HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")

# Python-internal test seam. Deliberately NOT an environment variable and NOT a
# CLI flag: a live gate invocation cannot select it, so the canonical lock is not
# redirectable at use time. The synthetic suite assigns it directly on the
# module object.
_TEST_LOCK_OVERRIDE: str | None = None
_TEST_PIN_OVERRIDE: str | None = None


def _pin() -> dict:
    """The execution pin. The seam lets the synthetic suite point at a stub's
    identity; it is module-internal, so the installed CLI cannot select it."""
    p = pathlib.Path(_TEST_PIN_OVERRIDE) if _TEST_PIN_OVERRIDE else PIN
    return json.loads(p.read_text()) if p.is_file() else {}

# Every PROBE_*/CPF2_* variable is stripped before canonical validation, so a
# live writer or gate cannot inherit a redirected lock, base, results root or
# test-mode token from its caller's environment.
SANITIZE_PREFIXES = ("PROBE_", "CPF2_", "CLAUDE_AUDIT_ARCHIVE")


def sanitized_env() -> dict:
    e = {k: v for k, v in os.environ.items()
         if not any(k.startswith(p) or k == p for p in SANITIZE_PREFIXES)}
    if _TEST_LOCK_OVERRIDE:
        e["PROBE_LOCK"] = _TEST_LOCK_OVERRIDE
    return e


def canonical_inputs_record(arm: str, worktree: pathlib.Path) -> dict | None:
    """THE helper: run the sanitized canonical check and return its COMPLETE
    semantic record, exactly as the runner would have stored it.

    Returning the whole object -- not a pass/fail -- is what lets stored evidence
    be compared field for field. Checking only `void` and `reasons` accepted an
    `observed` block that had been replaced wholesale with something internally
    contradictory, because nothing ever compared it to anything.
    """
    r = subprocess.run(
        [sys.executable, str(REPO / "eval" / "probe_gate.py"), "check-inputs",
         "--arm", arm, "--worktree", str(worktree), "--json"],
        capture_output=True, text=True, env=sanitized_env())
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return None


def canonical_inputs_check(arm: str, worktree: pathlib.Path) -> list[str]:
    rec = canonical_inputs_record(arm, worktree)
    if rec is None:
        return [f"INPUTS[{arm}]: validation produced unparseable output"]
    if rec.get("void") is False and not rec.get("reasons"):
        return []
    return [f"INPUTS[{arm}]: {x}" for x in rec.get("reasons", [])] or \
           [f"INPUTS[{arm}]: validation failed"]


def compare_structural(stored, expected, path: str = "$") -> list[str]:
    """Recursive exact structural comparison.

    Ordinary container equality is NOT a substitute for type checking. In Python
    `False == 0` and `True == 1`, so a nested `!=` cannot tell a boolean from an
    integer: changing `facts.child_exit` from `0` to `false` compared equal and
    passed. Type identity is therefore asserted at EVERY node, not only the top
    level, and containers are walked rather than compared wholesale.

    Returns a JSON-style path for each mismatch.
    """
    problems: list[str] = []
    if type(stored) is not type(expected):
        return [f"{path}: type is {type(stored).__name__}, expected "
                f"{type(expected).__name__}"]
    if isinstance(expected, dict):
        for k in sorted(set(expected) - set(stored)):
            problems.append(f"{path}.{k}: missing")
        for k in sorted(set(stored) - set(expected)):
            problems.append(f"{path}.{k}: unexpected")
        for k in sorted(set(stored) & set(expected)):
            problems += compare_structural(stored[k], expected[k], f"{path}.{k}")
        return problems
    if isinstance(expected, list):
        if len(stored) != len(expected):
            return [f"{path}: length {len(stored)}, expected {len(expected)}"]
        for i, (s, e) in enumerate(zip(stored, expected)):
            problems += compare_structural(s, e, f"{path}[{i}]")
        return problems
    if stored != expected:                       # scalars, after type identity
        problems.append(f"{path}: value differs")
    return problems


def compare_stored_record(label: str, stored, expected: dict) -> list[str]:
    """Exact semantic equality for a stored evidence record."""
    problems: list[str] = []
    if type(stored) is not dict:
        return [f"{label}: stored record is {type(stored).__name__}, not an object"]
    if stored.get("void") is not False:
        problems.append(f"{label}: `void` is not exactly boolean false")
    if stored.get("reasons") != [] or type(stored.get("reasons")) is not list:
        problems.append(f"{label}: `reasons` is not exactly an empty list")
    problems += [f"{label}: {x}" for x in compare_structural(stored, expected)]
    return problems


def validate_results_inventory(results: pathlib.Path) -> list[str]:
    """THE shared inventory validator: writer, verifier and gate all use it.

    The registered maximum is exactly two calls, so the results root must contain
    exactly attempt-001 and attempt-002 as real directories -- and nothing else
    attempt-prefixed. Validating only the two entries the receipt happens to list
    would let a third attempt sit unbound beside them, which is a third call the
    authorization never granted.
    """
    problems: list[str] = []
    if not results.is_dir():
        return [f"RESULTS_ABSENT: {results}"]
    found = sorted(p.name for p in results.iterdir() if p.name.startswith("attempt-"))
    if found != CANONICAL_ATTEMPTS:
        problems.append(f"INVENTORY: results root holds attempt-prefixed entries "
                        f"{found}, expected exactly {CANONICAL_ATTEMPTS}")
    for name in found:
        p = results / name
        if p.is_symlink():
            problems.append(f"INVENTORY_SYMLINK: {name}")
        elif not p.is_dir():
            problems.append(f"INVENTORY_NOT_A_DIRECTORY: {name}")
    for name in CANONICAL_ATTEMPTS:
        if not (results / name).is_dir() or (results / name).is_symlink():
            problems.append(f"INVENTORY_MISSING: {name} is not a real directory")
    return problems


def audit_attempts(attempts: list[pathlib.Path], results: pathlib.Path,
                   worktree: pathlib.Path) -> list[str]:
    """Refuse unless these really are two distinct, passing, canonical attempts.

    A manifest proves an artifact has not changed since it was hashed. It proves
    nothing about whether the artifact says PASS. So every claim is RE-DERIVED
    from the archived evidence: the deterministic contract is re-run, the log is
    re-classified, and the unchanged verifier is re-run against the corrected
    profile. VERDICT.txt, execution-contract.json, verifier-output.txt and
    observed-sets.json are treated as claims to check, never as authority.
    """
    import corrected_preflight_v2_contract as CPC
    import corrected_preflight_v2_evidence as EV
    problems: list[str] = []

    names = [a.name for a in attempts]
    if names != CANONICAL_ATTEMPTS:
        problems.append(f"ATTEMPTS_NONCANONICAL: expected exactly "
                        f"{CANONICAL_ATTEMPTS} in order, got {names}")
    if len(set(names)) != len(names):
        problems.append(f"ATTEMPTS_DUPLICATE_NAME: {names}")
    reals = [a.resolve() for a in attempts]
    if len(set(reals)) != len(reals):
        problems.append("ATTEMPTS_ALIASED: two entries resolve to the same "
                        "directory (duplicate, symlink or alias)")
    for a in attempts:
        if a.is_symlink():
            problems.append(f"ATTEMPT_SYMLINK: {a.name} is a symlink")
        if a.resolve().parent != results.resolve():
            problems.append(f"ATTEMPT_NOT_DIRECT_CHILD: {a.name} is not a direct "
                            f"child of {results}")
    if problems:
        return problems

    profile = CORRECTED_PROFILE
    for a in attempts:
        v = (a / "VERDICT.txt")
        if not v.is_file() or v.read_text().strip() != "PASS":
            problems.append(f"ATTEMPT_NOT_PASS: {a.name} VERDICT.txt is not exactly PASS")
        # re-run the contract from the archived transcript
        try:
            child = int((a / "child-exit-code.txt").read_text().strip())
        except (OSError, ValueError):
            child = None
            problems.append(f"ATTEMPT_NO_CHILD_EXIT: {a.name}")
        wd = (a / "watchdog-fired.txt").read_text().strip().lower() if (a / "watchdog-fired.txt").is_file() else "?"
        if wd != "false":
            problems.append(f"ATTEMPT_WATCHDOG: {a.name} watchdog_fired={wd}")
        if child != 0:
            problems.append(f"ATTEMPT_CHILD_EXIT: {a.name} exited {child}")
        reasons, facts = CPC.check(a / "stream.jsonl", child, wd == "true",
                                   str(worktree.resolve()))
        if reasons:
            problems.append(f"ATTEMPT_CONTRACT: {a.name}: {reasons[0]}")
        # The STORED contract is bound in the receipt as evidence. Re-derivation
        # is the truth, but a stored artifact that CONTRADICTS it means the
        # attempt tree is internally inconsistent, and an inconsistent tree is
        # not evidence of anything.
        sc = a / "execution-contract.json"
        if not sc.is_file():
            problems.append(f"ATTEMPT_NO_CONTRACT_ARTIFACT: {a.name}")
        else:
            try:
                stored_c = json.loads(sc.read_text())
            except json.JSONDecodeError as e:
                problems.append(f"ATTEMPT_CONTRACT_MALFORMED: {a.name}: {e}")
            else:
                if stored_c.get("void") is not False or stored_c.get("reasons"):
                    problems.append(f"ATTEMPT_CONTRACT_ARTIFACT: {a.name} stored "
                                    f"execution-contract.json records a Void")
        if sha_file(a / "prompt.txt") != EXPECTED_PROMPT_SHA:
            problems.append(f"ATTEMPT_PROMPT_SHA: {a.name}")
        # re-run the unchanged verifier against the archived log
        r = subprocess.run(
            [sys.executable, str(REPO / "scripts" / "check-instructions-loaded.py"),
             "--verify", "--profile", str(profile),
             "--log", str(a / "instructions-loaded.jsonl"),
             "--worktree", str(worktree), "--settle", "0.1", "--timeout", "10"],
            capture_output=True, text=True)
        if r.returncode != 0:
            problems.append(f"ATTEMPT_VERIFIER_EXIT: {a.name} re-verification exits "
                            f"{r.returncode}, not 0")
        vo = a / "verifier-output.txt"
        if not vo.is_file():
            problems.append(f"ATTEMPT_NO_VERIFIER_ARTIFACT: {a.name}")
        else:
            text = vo.read_text()
            if "verifier exit=0" not in text or "all checks pass" not in text:
                problems.append(f"ATTEMPT_VERIFIER_ARTIFACT: {a.name} stored "
                                f"verifier-output.txt does not record a passing run, "
                                f"which contradicts re-verification")
        # re-derive the evidence and compare with what is stored
        try:
            fresh = EV.derive(a / "instructions-loaded.jsonl", worktree)
        except EV.Invalid as e:
            problems.append(f"ATTEMPT_LOG_INVALID: {a.name}: {e}")
            continue
        stored_p = a / "observed-sets.json"
        if not stored_p.is_file():
            problems.append(f"ATTEMPT_NO_OBSERVED_SETS: {a.name}")
        else:
            try:
                stored = json.loads(stored_p.read_text())
            except json.JSONDecodeError as e:
                problems.append(f"ATTEMPT_OBSERVED_SETS_MALFORMED: {a.name}: {e}")
                continue
            if stored != fresh:
                problems.append(f"ATTEMPT_OBSERVED_SETS_MISMATCH: {a.name} stored "
                                f"evidence does not re-derive from the raw log")
        # --- D: revalidate, do not merely hash ------------------------------
        v = a / "VERDICT.txt"
        if v.is_file() and v.read_bytes() != b"PASS\n":
            problems.append(f"ATTEMPT_VERDICT_BYTES: {a.name} VERDICT.txt is not "
                            f"byte-exact 'PASS\\n'")
        fresh_rec = canonical_inputs_record("production", worktree)
        if fresh_rec is None:
            problems.append(f"ATTEMPT_INPUTS_UNDERIVABLE: {a.name}")
        elif fresh_rec.get("void") is not False or fresh_rec.get("reasons"):
            problems.append(f"ATTEMPT_INPUTS_STALE: {a.name}: the production "
                            f"worktree no longer satisfies the canonical inputs")
        for name in ("immutable-inputs.json", "immutable-inputs-after.json"):
            f = a / name
            if not f.is_file():
                problems.append(f"ATTEMPT_INPUTS_ABSENT: {a.name}/{name}")
                continue
            try:
                rec = json.loads(f.read_text())
            except json.JSONDecodeError as e:
                problems.append(f"ATTEMPT_INPUTS_MALFORMED: {a.name}/{name}: {e}")
                continue
            if fresh_rec is not None:
                problems += [f"ATTEMPT_INPUTS[{a.name}/{name}] {x.split(': ', 1)[-1]}"
                             for x in compare_stored_record(name, rec, fresh_rec)]
        for name in ("git-status.before", "git-status.after"):
            f = a / name
            if not f.is_file():
                problems.append(f"ATTEMPT_NO_GIT_STATUS: {a.name}/{name}")
            elif f.read_bytes() != b"":
                problems.append(f"ATTEMPT_GIT_STATUS: {a.name}/{name} is not empty")
        ident = a / "execution-identity.txt"
        if not ident.is_file():
            problems.append(f"ATTEMPT_NO_IDENTITY: {a.name}")
        else:
            kv = dict(l.split("=", 1) for l in ident.read_text().splitlines() if "=" in l)
            pin = _pin()
            for k, want in (("claude_version_before", pin.get("claude_version_number")),
                            ("claude_version_after", pin.get("claude_version_number")),
                            ("claude_sha256_before", pin.get("sha256")),
                            ("claude_sha256_after", pin.get("sha256"))):
                if kv.get(k) != want:
                    problems.append(f"ATTEMPT_IDENTITY: {a.name} {k} does not match "
                                    f"the registered pin")
        if sc.is_file():
            try:
                sc_d = json.loads(sc.read_text())
            except json.JSONDecodeError:
                pass
            else:
                # The complete expected object, reconstructed from re-derivation.
                # Comparing an allowlist of seven fact keys accepted extra,
                # missing and mistyped facts, so the stored contract could
                # contradict the run it claims to describe.
                # Normalise through the SAME serialisation the runner used, so
                # a pure encoding artifact (a tuple becoming a list on
                # round-trip) is not mistaken for a semantic contradiction. The
                # comparison stays exact; only the encoding is equalised.
                expected = json.loads(json.dumps(
                    {"void": bool(reasons), "reasons": reasons, "facts": facts},
                    default=str))
                problems += [f"ATTEMPT_CONTRACT_OBJECT[{a.name}] {x.split(': ', 1)[-1]}"
                             for x in compare_stored_record("execution-contract.json",
                                                            sc_d, expected)]

        prof = json.loads(profile.read_text())
        if fresh["startup"] != sorted(prof["startup"]["required"]):
            problems.append(f"ATTEMPT_STARTUP_SET: {a.name} does not match the profile")
        want_lazy = {k: sorted(v["required"]) for k, v in prof["triggers"].items()}
        if fresh["lazy_by_trigger"] != want_lazy:
            problems.append(f"ATTEMPT_LAZY_SET: {a.name} does not match the profile")
    return problems


def build_receipt(attempts: list[pathlib.Path], worktree: pathlib.Path) -> dict:
    if len(attempts) != 2:
        raise SystemExit(f"REFUSED: a receipt binds exactly two attempts, got {len(attempts)}")
    results = attempts[0].resolve().parent
    problems = validate_results_inventory(results)
    if not (results / CLAIM_NAME).is_dir():
        problems.append(f"CLAIM_ABSENT: {CLAIM_NAME} must be retained at mint time")
    problems += canonical_inputs_check("production", worktree)
    problems += audit_attempts(attempts, results, worktree)
    if problems:
        raise SystemExit("REFUSED: " + "; ".join(problems))
    import corrected_preflight_v2_evidence as EV
    per = []
    for a in attempts:
        _p, mh = write_manifest(a)
        per.append({
            "attempt": a.name,
            "attempt_manifest_sha256": mh,
            "instructions_loaded_sha256": sha_file(a / "instructions-loaded.jsonl"),
            "verifier_evidence_sha256": sha_file(a / "verifier-output.txt"),
            "observed_sets": EV.derive(a / "instructions-loaded.jsonl", worktree),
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

    if r.get("note") != RECEIPT_NOTE:
        problems.append("RECEIPT_NOTE: the registered note value was altered")
    for k, v in sorted(r.items()):
        if k.endswith("_sha256") and isinstance(v, str) and not HEX64.match(v):
            problems.append(f"RECEIPT_HASH_SYNTAX: {k} is not lowercase 64-hex")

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

    # --- nested attempt schema: exact fields, exact types, no aliases -------
    seen_names, seen_manifests, seen_paths = set(), set(), set()
    root = receipt.parent
    for i, a in enumerate(atts):
        if not isinstance(a, dict):
            problems.append(f"ATTEMPT_NOT_OBJECT: entry {i}")
            continue
        missing = ATTEMPT_FIELDS - set(a)
        extra = set(a) - ATTEMPT_FIELDS
        for k in sorted(missing):
            problems.append(f"ATTEMPT_FIELD_MISSING: entry {i}: {k}")
        for k in sorted(extra):
            problems.append(f"ATTEMPT_FIELD_EXTRA: entry {i}: {k}")
        name = a.get("attempt")
        if not isinstance(name, str) or not name:
            problems.append(f"ATTEMPT_NAME_TYPE: entry {i}")
            continue
        if name in seen_names:
            problems.append(f"ATTEMPT_DUPLICATE_NAME: {name} appears twice")
        seen_names.add(name)
        for key in ("attempt_manifest_sha256", "instructions_loaded_sha256",
                    "verifier_evidence_sha256"):
            v = a.get(key)
            if not isinstance(v, str) or len(v) != 64:
                problems.append(f"ATTEMPT_HASH_TYPE: entry {i}: {key} is not a sha256")
        mh = a.get("attempt_manifest_sha256")
        if isinstance(mh, str):
            if mh in seen_manifests:
                problems.append(f"ATTEMPT_DUPLICATE_MANIFEST: {name} reuses another "
                                f"attempt's manifest hash -- two entries, one call")
            seen_manifests.add(mh)
        if not isinstance(a.get("observed_sets"), dict):
            problems.append(f"ATTEMPT_OBSERVED_SETS_TYPE: entry {i}")

        d = root / name
        if not d.is_dir():
            problems.append(f"ATTEMPT_ABSENT: {name}")
            continue
        real = str(d.resolve())
        if real in seen_paths:
            problems.append(f"ATTEMPT_ALIASED: {name} resolves to an already-bound "
                            f"directory")
        seen_paths.add(real)
        if d.is_symlink():
            problems.append(f"ATTEMPT_SYMLINK: {name}")
        problems += verify_manifest(d)
        m = d / MANIFEST_NAME
        if m.is_file() and sha_bytes(m.read_bytes()) != mh:
            problems.append(f"ATTEMPT_MANIFEST_SHA: {name} no longer matches the receipt")
        for key, rel in (("instructions_loaded_sha256", "instructions-loaded.jsonl"),
                         ("verifier_evidence_sha256", "verifier-output.txt")):
            if sha_file(d / rel) != a.get(key):
                problems.append(f"ATTEMPT_ARTIFACT_SHA: {name}/{rel}")
        # observed_sets is a CLAIM: re-derive it from the raw log and compare.
        import corrected_preflight_v2_evidence as EV
        try:
            fresh = EV.derive(d / "instructions-loaded.jsonl", worktree)
        except EV.Invalid as e:
            problems.append(f"ATTEMPT_LOG_INVALID: {name}: {e}")
        else:
            if a.get("observed_sets") != fresh:
                problems.append(f"ATTEMPT_OBSERVED_SETS_FORGED: {name} bound sets do "
                                f"not re-derive from the raw log")
    if sorted(seen_names) != CANONICAL_ATTEMPTS:
        problems.append(f"ATTEMPTS_NONCANONICAL: {sorted(seen_names)} != {CANONICAL_ATTEMPTS}")
    if [a.get("attempt") for a in atts if isinstance(a, dict)] != CANONICAL_ATTEMPTS:
        problems.append("ATTEMPTS_ORDER: entries must be in canonical order")
    if r.get("confirmatory_preflight") is not True:
        problems.append("RECEIPT_CONFIRMATORY_FLAG: confirmatory_preflight must be "
                        "exactly boolean true")

    # The same semantic audit the writer runs, re-run at USE time. Hash equality
    # only proves an artifact has not changed since it was bound; it says nothing
    # about whether that artifact says PASS. A receipt whose attempts were
    # tampered with and re-manifested would otherwise verify clean.
    problems += validate_results_inventory(root)
    if not (root / CLAIM_NAME).is_dir():
        problems.append(f"CLAIM_ABSENT: the retained {CLAIM_NAME} is required")
    marker = root / COMPLETE_MARKER
    if not marker.is_file():
        problems.append(f"COMPLETE_MARKER_ABSENT: {COMPLETE_MARKER}")
    elif marker.read_text() != COMPLETE_TEXT:
        problems.append(f"COMPLETE_MARKER_ALTERED: {COMPLETE_MARKER} does not match "
                        f"the exact text the runner writes")
    problems += canonical_inputs_check("production", worktree)

    dirs = [root / a["attempt"] for a in atts
            if isinstance(a, dict) and isinstance(a.get("attempt"), str)
            and (root / a["attempt"]).is_dir()]
    if len(dirs) == 2:
        problems += audit_attempts(dirs, root, worktree)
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
