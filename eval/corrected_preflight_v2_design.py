#!/usr/bin/env python3
"""
corrected_preflight_v2_design.py — the design-identity gate.

    python3 eval/corrected_preflight_v2_design.py verify [--worktree WT] [--json]

Exit 0 = every registered design input matches. Exit 3 = mismatch.

WHY IT RUNS BEFORE THE CLAIM
    Design drift used to be caught only by the receipt writer, i.e. AFTER both
    model calls had been spent and the tranche authorization consumed. A
    pre-existing mismatch should cost nothing: it is Refused before the atomic
    claim and before any call. The same checks then repeat after each call,
    before scoring, before manifest generation and before receipt writing, where
    a mismatch means drift DURING the run and is Void.

ARCHIVE LOCATION IS NOT REDIRECTABLE
    `CLAUDE_AUDIT_ARCHIVE` used to silently redirect the archive lookup, so a
    live run could be pointed at a fabricated design input. It is now refused
    outside explicit synthetic test mode.
"""
from __future__ import annotations
import argparse, hashlib, json, os, pathlib, subprocess, sys

OK, VOID = 0, 3
REPO = pathlib.Path(__file__).resolve().parent.parent
TEST_MODE_TOKEN = "synthetic-suite-only-not-a-live-run"


def archive_root() -> pathlib.Path:
    override = os.environ.get("CLAUDE_AUDIT_ARCHIVE")
    if override:
        if os.environ.get("PROBE_TEST_MODE") != TEST_MODE_TOKEN:
            raise SystemExit(
                "REFUSED: CLAUDE_AUDIT_ARCHIVE is set in a live run. The registered "
                "archive location is not redirectable; a redirected archive would "
                "let a fabricated design input authorise a run.")
        return pathlib.Path(override)
    return REPO.parent / "claude-code-audit-archive"


# Registered constants (execution amendment 3).
EXPECTED = {
    "corrected_profile_sha256": "6f80cf6d82f77aaae146e3c8e16ebaae0f5a54d9c7618305301d8add8eb48109",
    "source_production_profile_sha256": "71be2c23530de7ded69b8eb45c8fdac9ec002d2c74e92cffe4b0920dc5b10a49",
    "derivation_record_sha256": "8e1f1117262e355d9c85eb9b0ba9eddcc81a2be5a0425ab655c0381619a93ef8",
    "amendment_3_sha256": "dfb430397cc84d06a53b2feea622884d855f9446771ecae676a2b08f22fda751",
    "prompt_sha256": "a1544693302621f8525ad5633bcd31208c6dde533506b5cda38133b5ec3d8fee",
}
PROMPT_TEXT = (
    "Do exactly these two things and nothing else.\n"
    "1. Read the file scripts/R/03_analyze.R\n"
    "2. Reply with exactly: PROBE COMPLETE\n"
    "Make no edits. Create no files. Run no commands. Read no other file.\n")


def sha_file(p: pathlib.Path) -> str | None:
    p = pathlib.Path(p)
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None


def paths() -> dict:
    A = archive_root()
    return {
        "corrected_profile": REPO / "eval/profiles/corrected-preflight-v2.json",
        "design_input": A / "design-inputs/corrected-preflight-v2/corrected-preflight-v2.profile.json",
        "source_production_profile": REPO / "eval/profiles/production.json",
        "derivation_record": A / "design-inputs/corrected-preflight-v2/derivation.json",
        "amendment_3": A / "prereg/amendments/2026-08-28_execution-amendment-3-corrected-preflight-v2-profile.md",
        "canonical_settings": REPO / "eval/settings.eval.json",
        "execution_pin": REPO / "eval/execution_pin.json",
    }


def identities() -> dict:
    p = paths()
    pin = json.loads(p["execution_pin"].read_text()) if p["execution_pin"].is_file() else {}
    return {
        "prompt_sha256": hashlib.sha256(PROMPT_TEXT.encode()).hexdigest(),
        "corrected_profile_sha256": sha_file(p["corrected_profile"]),
        "design_input_sha256": sha_file(p["design_input"]),
        "source_production_profile_sha256": sha_file(p["source_production_profile"]),
        "derivation_record_sha256": sha_file(p["derivation_record"]),
        "amendment_3_sha256": sha_file(p["amendment_3"]),
        "canonical_settings_sha256": sha_file(p["canonical_settings"]),
        "claude_version": pin.get("claude_version_number"),
        "claude_executable_sha256": pin.get("sha256"),
        "model": pin.get("model_pin"),
        "effort": pin.get("effort_pin"),
    }


def verify(worktree: pathlib.Path | None = None) -> tuple[list[str], dict]:
    reasons: list[str] = []
    p = paths()
    for name in ("design_input", "derivation_record", "amendment_3"):
        if not p[name].is_file():
            reasons.append(f"DESIGN_ARCHIVE_UNAVAILABLE: {name} is required but "
                           f"absent at {p[name]}")
    ident = identities()
    for k, want in EXPECTED.items():
        if ident.get(k) != want:
            reasons.append(f"DESIGN_DRIFT: {k} is {str(ident.get(k))[:16]}..., "
                           f"registered {want[:16]}...")
    if ident["design_input_sha256"] is not None and \
            ident["corrected_profile_sha256"] != ident["design_input_sha256"]:
        reasons.append("DESIGN_PARITY: the installed public profile is not "
                       "byte-identical to the archived design input")

    sys.path.insert(0, str(REPO / "eval"))
    import corrected_preflight_v2_runtime as cpr
    rt, _ = cpr.verify()
    reasons += rt

    if worktree is not None:
        r = subprocess.run([sys.executable, str(REPO / "eval" / "probe_gate.py"),
                            "check-inputs", "--arm", "production",
                            "--worktree", str(worktree)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            reasons.append("DESIGN_IMMUTABLE_INPUTS: the production immutable "
                           "inputs do not match the registered lock")
    return reasons, ident


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["verify"])
    ap.add_argument("--worktree", default=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    reasons, ident = verify(pathlib.Path(a.worktree) if a.worktree else None)
    if a.json:
        print(json.dumps({"void": bool(reasons), "reasons": reasons,
                          "identities": ident}, indent=2))
    else:
        print("corrected-preflight-v2-design")
        for r in reasons:
            print(f"  MISMATCH  {r}")
        print("corrected-preflight-v2-design: all registered design inputs match"
              if not reasons else
              f"corrected-preflight-v2-design: {len(reasons)} mismatch(es)")
    return OK if not reasons else VOID


if __name__ == "__main__":
    sys.exit(main())
