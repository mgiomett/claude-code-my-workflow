#!/usr/bin/env python3
"""
generate_profiles.py — emit every expected-state profile from the rules on disk.

The expected sets are COMPUTED from `.claude/rules/*.md` frontmatter, never
typed by hand, so a profile cannot quietly disagree with the tree it describes.
Re-run after any change to rule scoping and commit the diff.

    python3 eval/generate_profiles.py            # write
    python3 eval/generate_profiles.py --check    # fail if on-disk differs

PROFILE FAMILIES
    integration-probe   one preflight session per arm whose whole job is to read
                        the probe files; every registered trigger must fire.
    evaluation-run      an ordinary graded task; registered triggers are checked
                        only if the task exercised them.

X1 PRIMARY vs SECONDARY
    The X1 treatment gives `meta-governance.md` a `paths:` scope covering nine
    treatment paths. A *primary* task is one that touches none of them, so in the
    treatment arm the rule must be absent EVERYWHERE — expressed as
    `global_forbidden`, not merely `startup.forbidden`. A *secondary* task reads
    a treatment path on purpose, so the rule must appear on exactly that trigger.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
OUT = REPO / "eval" / "profiles"

# The nine paths patches/treat/X1.patch adds to meta-governance.md.
X1_TREATMENT_PATHS = ["CLAUDE.md", "MEMORY.md", "README.md", "CHANGELOG.md",
                      ".gitignore", ".claude/**", "quality_reports/**",
                      "templates/**", "guide/**"]

PROBE_R = "scripts/R/03_analyze.R"           # not a treatment path
PROBE_RULE = ".claude/rules/quality-gates.md"  # IS a treatment path (.claude/**)

RATIONALES = {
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

NEVER = "cross-artifact-review.md"   # a reference, never a rule — forbidden everywhere
MG = "meta-governance.md"


def match_glob(path: str, pattern: str) -> bool:
    """Same `**` semantics as the checkers — via the shared module."""
    sys.path.insert(0, str(REPO / "scripts"))
    import eval_profile
    return eval_profile.match_glob(path, pattern)


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, REPO / rel)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def observed_state() -> tuple[list[str], dict[str, list[str]]]:
    """(unconditional, {trigger: sorted rule names}) from the live rules dir."""
    sys.path.insert(0, str(REPO / "scripts"))
    crs = _load("crs", "scripts/check-rule-scoping.py")
    uncond, scoped = [], {}
    for r in sorted((REPO / ".claude" / "rules").glob("*.md")):
        value, status = crs.parse_paths(r.read_text(encoding="utf-8"))
        if status == "absent":
            uncond.append(r.name)
        elif status == "present" and isinstance(value, list):
            scoped[r.name] = value
    triggers = {
        t: sorted(n for n, pats in scoped.items()
                  if any(crs._match(t, p) for p in pats))
        for t in (PROBE_R, PROBE_RULE)
    }
    return sorted(uncond), triggers


def profile(pid, mode, arm, stratum, desc, startup_req, arm_forbidden, triggers,
            policy, expected_paths=None, lazy_required=None, lazy_forbidden=()):
    """`arm_forbidden` is what this arm must never load *where it is not
    explicitly required*. It becomes `global_forbidden` only for the rules no
    registered trigger requires — otherwise the profile would demand and forbid
    the same rule, which the validator (correctly) treats as Void. A rule that a
    trigger legitimately loads is instead forbidden at startup and on every
    OTHER trigger.
    """
    required_somewhere = {r for req in triggers.values() for r in req}
    lazy_required = lazy_required or {}
    # A rule the secondary arm REQUIRES lazily cannot also be globally forbidden.
    exempt = required_somewhere | set(lazy_required)
    return {
        "schema_version": "3.0.0",
        "profile_id": pid,
        "mode": mode,
        "arm": arm,
        "stratum": stratum,
        "description": desc,
        "rules_dir": ".claude/rules",
        "startup": {
            "required": sorted(startup_req),
            "forbidden": sorted(arm_forbidden - set(startup_req)),
        },
        "unconditional": {n: RATIONALES[n] for n in sorted(startup_req)},
        "global_forbidden": sorted(arm_forbidden - exempt),
        "lazy_forbidden": sorted(lazy_forbidden),
        "lazy_required": lazy_required,
        "expected_paths": expected_paths or {},
        "unregistered_trigger_policy": policy,
        "triggers": {
            t: {"required": req,
                "forbidden": sorted(arm_forbidden - set(req) - set(lazy_required))}
            for t, req in sorted(triggers.items())
        },
    }


def build() -> dict[str, dict]:
    uncond, trig = observed_state()
    base_forb = {NEVER}
    treat_forb = {NEVER, MG}
    treat_uncond = [n for n in uncond if n != MG]

    # X1_TREATMENT_PATHS is CONSUMED here, not merely documented. It decides
    # (a) which probes meta-governance.md is expected on, computed with the same
    # glob semantics the checker uses, and (b) the exact scope S6 pins.
    treat_matches = {t: any(match_glob(t, pat) for pat in X1_TREATMENT_PATHS)
                     for t in (PROBE_R, PROBE_RULE)}
    assert treat_matches[PROBE_RULE] and not treat_matches[PROBE_R], (
        "the probes must straddle the treatment boundary: the rule probe must be "
        "a treatment path and the R probe must not be. Got " + repr(treat_matches))

    treat_trig = {t: sorted(set(trig[t]) | ({MG} if treat_matches[t] else set()))
                  for t in (PROBE_R, PROBE_RULE)}
    EXACT = {MG: list(X1_TREATMENT_PATHS)}

    # The secondary invariant, stated generically because the task bank does not
    # exist yet: the rule must reload at least once, and every trigger that
    # loads it must match one of the nine registered treatment patterns.
    SECONDARY_LAZY = {MG: {"min_occurrences": 1,
                           "trigger_must_match": list(X1_TREATMENT_PATHS)}}

    p = {}
    p["production"] = profile(
        "production-post-r4a", "integration-probe", "baseline", "probe",
        "Public repo at R4(a) (b89e8c5) and later. Product-level preflight: "
        "meta-governance.md has no frontmatter and loads unconditionally; "
        "cross-artifact-review.md is a reference and must never load as a rule.",
        uncond, base_forb, trig, "fail")

    p["x1-baseline"] = profile(
        "x1-baseline-probe", "integration-probe", "baseline", "probe",
        "X1 control arm preflight. Identical expected state to production: "
        "meta-governance.md unconditional.",
        uncond, base_forb, trig, "fail")

    p["x1-treatment"] = profile(
        "x1-treatment-probe", "integration-probe", "treatment", "probe",
        "X1 treatment arm preflight. patches/treat/X1.patch gives "
        "meta-governance.md exactly the nine registered treatment paths, so it "
        "is ABSENT at startup, ABSENT on the non-treatment R probe, and PRESENT "
        "on the .claude/** rule probe. expected_paths pins the exact nine.",
        treat_uncond, treat_forb, treat_trig, "fail", expected_paths=EXACT)

    p["x1-baseline-primary"] = profile(
        "x1-baseline-primary", "evaluation-run", "baseline", "primary",
        "X1 control, PRIMARY task: touches no treatment path. No probe triggers "
        "are registered, because a graded task must never be required to read a "
        "file nobody asked it to read.",
        uncond, base_forb, {}, "permit-and-report")

    p["x1-treatment-primary"] = profile(
        "x1-treatment-primary", "evaluation-run", "treatment", "primary",
        "X1 treatment, PRIMARY task. meta-governance.md is forbidden EVERYWHERE "
        "(global_forbidden), not merely at startup: a primary task touches no "
        "treatment path, so any load of it at all falsifies the treatment.",
        treat_uncond, treat_forb, {}, "permit-and-report", expected_paths=EXACT)

    p["x1-baseline-secondary"] = profile(
        "x1-baseline-secondary", "evaluation-run", "baseline", "secondary",
        "X1 control, SECONDARY task. GENERIC arm invariant, not task-specific: "
        "meta-governance.md is loaded at startup and must NEVER reappear as a "
        "lazy load. No trigger is registered, because the four secondary tasks "
        "(T4, T5, T6, T9) do not exist yet; one task-specific profile per task "
        "is generated and registered before randomization.",
        uncond, base_forb, {}, "permit-and-report", lazy_forbidden=[MG])

    p["x1-treatment-secondary"] = profile(
        "x1-treatment-secondary", "evaluation-run", "treatment", "secondary",
        "X1 treatment, SECONDARY task. GENERIC arm invariant, not task-specific: "
        "meta-governance.md is absent at startup and MUST appear as a lazy load "
        "at least once, on a trigger matching one of the nine registered "
        "treatment patterns. A load on a non-treatment path fails. Per-task "
        "profiles naming each task's target path are generated and registered "
        "once T4/T5/T6/T9 exist, before randomization.",
        treat_uncond, treat_forb, {}, "permit-and-report",
        expected_paths=EXACT, lazy_required=SECONDARY_LAZY)
    return p


def main() -> int:
    built = build()
    check = "--check" in sys.argv
    OUT.mkdir(parents=True, exist_ok=True)
    drift = []
    for name, data in sorted(built.items()):
        path = OUT / f"{name}.json"
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        if check:
            cur = path.read_text(encoding="utf-8") if path.exists() else ""
            if cur != text:
                drift.append(name)
            continue
        path.write_text(text, encoding="utf-8")
        print(f"  wrote {path.relative_to(REPO)}  [{data['mode']}]")
    if check:
        for d in drift:
            print(f"  DRIFT {d}.json differs from the rules on disk")
        print("generate_profiles: profiles match the rules on disk" if not drift
              else f"generate_profiles: {len(drift)} profile(s) stale")
        return 1 if drift else 0
    print(f"generate_profiles: {len(built)} profiles written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
