#!/usr/bin/env python3
"""
eval_profile.py — the one expected-state profile loader/validator.

`check-instructions-loaded.py` and `check-rule-scoping.py` both read profiles.
They used to validate them separately, which is how a whole class of malformed
profile reached a membership test before a type test:

    "mode": []          ->  TypeError: unhashable type: 'list'

A traceback is not a verdict. Every malformed profile must come back as **Void
with a diagnostic**, so the run is discarded rather than crashing the harness or,
worse, being scored. Scalars are therefore type-checked BEFORE any membership or
set operation touches them.

SCHEMA 3.0.0
    {
      "schema_version": "3.0.0",
      "profile_id":  "<id>",
      "mode":        "integration-probe" | "evaluation-run",
      "arm":         "baseline" | "treatment",
      "stratum":     "probe" | "primary" | "secondary",
      "description": "<prose>",
      "rules_dir":   ".claude/rules",
      "startup":         {"required": [...], "forbidden": [...]},
      "unconditional":   {"<rule.md>": "<non-empty rationale>"},
      "global_forbidden": [...],
      "lazy_forbidden":   [...],
      "lazy_required": {
        "<rule.md>": {"min_occurrences": 1, "trigger_must_match": ["<glob>"]}
      },
      "expected_paths": {"<rule.md>": ["<exact glob>", ...]},
      "unregistered_trigger_policy": "fail" | "permit-and-report",
      "triggers": {"<worktree-relative path>": {"required": [...], "forbidden": [...]}}
    }

WHY `expected_paths` EXISTS
    The X1 treatment is a specific NINE-pattern scope on `meta-governance.md`.
    `check-rule-scoping.py` only ever asked whether that rule had *some*
    non-empty `paths:` list, so a two-pattern fixture passed as "the treatment".
    `expected_paths` pins the exact set: equality, no duplicates, no extras, no
    substitutions. Order is ignored; membership is not.

WHY `lazy_required` / `lazy_forbidden` EXIST
    The X1 *secondary* arm's whole claim is that the rule reloads mid-session on
    a treatment path. Registering one trigger could not express that: a task
    could produce an unregistered trigger under `permit-and-report`, never load
    the rule at all, and pass. `lazy_required` states the invariant directly —
    the rule must appear as a lazy load at least N times, and EVERY trigger that
    loads it must match one of the registered treatment patterns.
    `lazy_forbidden` states the baseline mirror: already loaded at startup, it
    must never reappear lazily.
"""

from __future__ import annotations

import json
import pathlib
import re

SUPPORTED_SCHEMA = {"3.0.0"}
MODES = {"integration-probe", "evaluation-run"}
ARMS = {"baseline", "treatment"}
STRATA = {"probe", "primary", "secondary"}
POLICIES = {"fail", "permit-and-report"}

REQUIRED_KEYS = ("schema_version", "profile_id", "mode", "arm", "stratum",
                 "rules_dir", "startup", "unconditional", "global_forbidden",
                 "lazy_forbidden", "lazy_required", "expected_paths",
                 "unregistered_trigger_policy", "triggers")

_SAFE_COMPONENT = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


class Void(Exception):
    """The instrument cannot trust its own input. Never a pass, never a crash."""


# ---- scalar/type helpers: TYPE FIRST, membership second ----------------------

def want_str(obj, where: str) -> str:
    """Type-check before any membership or set operation. This ordering is the
    whole point of the module: `"mode": []` must produce a diagnostic, not
    `TypeError: unhashable type: 'list'`."""
    if not isinstance(obj, str):
        raise Void(f"{where} must be a string, got {type(obj).__name__} ({obj!r})")
    if not obj.strip():
        raise Void(f"{where} must be a non-empty string")
    return obj


def want_enum(obj, allowed: set[str], where: str) -> str:
    return _enum(want_str(obj, where), allowed, where)


def _enum(value: str, allowed: set[str], where: str) -> str:
    if value not in allowed:
        raise Void(f"{where} must be one of {sorted(allowed)}, got {value!r}")
    return value


def want_strlist(obj, where: str) -> list[str]:
    if not isinstance(obj, list):
        raise Void(f"{where} must be a list, got {type(obj).__name__}")
    for x in obj:
        want_str(x, f"{where} entry")
    if len(set(obj)) != len(obj):
        raise Void(f"{where} contains duplicates: "
                   f"{sorted({x for x in obj if obj.count(x) > 1})}")
    return obj


def want_int(obj, where: str, minimum: int = 0) -> int:
    if isinstance(obj, bool) or not isinstance(obj, int):
        raise Void(f"{where} must be an integer, got {type(obj).__name__} ({obj!r})")
    if obj < minimum:
        raise Void(f"{where} must be >= {minimum}, got {obj}")
    return obj


def disjoint(a, b, wa: str, wb: str) -> None:
    both = set(a) & set(b)
    if both:
        raise Void(f"{wa} and {wb} both list {sorted(both)}; a rule cannot be "
                   f"required and forbidden at once")


def safe_component(value: str, where: str) -> str:
    """A single filename component: no separators, no traversal, no emptiness."""
    want_str(value, where)
    if "/" in value or "\\" in value or value in (".", "..") or "\x00" in value:
        raise Void(f"{where} must be one safe filename component, got {value!r}")
    if not _SAFE_COMPONENT.match(value):
        raise Void(f"{where} must match {_SAFE_COMPONENT.pattern}, got {value!r}")
    return value


def inside(rel: str, worktree: pathlib.Path, where: str) -> pathlib.Path:
    want_str(rel, where)
    if pathlib.PurePosixPath(rel).is_absolute() or rel.startswith("~"):
        raise Void(f"{where} must be worktree-relative, got {rel!r}")
    resolved = (worktree / rel).resolve()
    if not resolved.is_relative_to(worktree.resolve()):
        raise Void(f"{where} {rel!r} resolves outside the worktree ({resolved})")
    return resolved


def match_glob(path: str, pattern: str) -> bool:
    """`**` spans zero or more segments, as picomatch does. `fnmatch` treats it
    as a plain `*` and would call `Slides/**/*.tex` a non-match for
    `Slides/x.tex`."""
    try:
        return pathlib.PurePosixPath(path).full_match(pattern)
    except (AttributeError, ValueError):
        import fnmatch
        return fnmatch.fnmatch(path, pattern.replace("**/", ""))


# ---- the loader --------------------------------------------------------------

def load(path: pathlib.Path, worktree: pathlib.Path) -> dict:
    """Validate hard; return the profile. Raises Void with a diagnostic."""
    try:
        p = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise Void(f"profile unreadable: {e}")
    if not isinstance(p, dict):
        raise Void(f"profile must be a JSON object, got {type(p).__name__}")

    for k in REQUIRED_KEYS:
        if k not in p:
            raise Void(f"profile missing required key {k!r}")

    # --- scalars: every one type-checked before it is used as a set member ---
    _enum(want_str(p["schema_version"], "schema_version"),
          SUPPORTED_SCHEMA, "schema_version")
    want_str(p["profile_id"], "profile_id")
    want_enum(p["mode"], MODES, "mode")
    want_enum(p["arm"], ARMS, "arm")
    want_enum(p["stratum"], STRATA, "stratum")
    want_enum(p["unregistered_trigger_policy"], POLICIES,
              "unregistered_trigger_policy")
    inside(want_str(p["rules_dir"], "rules_dir"), worktree, "rules_dir")

    # --- startup -------------------------------------------------------------
    if not isinstance(p["startup"], dict):
        raise Void(f"startup must be an object, got {type(p['startup']).__name__}")
    sreq = want_strlist(p["startup"].get("required"), "startup.required")
    sforb = want_strlist(p["startup"].get("forbidden"), "startup.forbidden")
    disjoint(sreq, sforb, "startup.required", "startup.forbidden")

    gforb = want_strlist(p["global_forbidden"], "global_forbidden")
    disjoint(sreq, gforb, "startup.required", "global_forbidden")

    lforb = want_strlist(p["lazy_forbidden"], "lazy_forbidden")

    # --- unconditional -------------------------------------------------------
    if not isinstance(p["unconditional"], dict):
        raise Void(f"unconditional must be an object, "
                   f"got {type(p['unconditional']).__name__}")
    for name, rationale in p["unconditional"].items():
        want_str(name, "unconditional key")
        if not isinstance(rationale, str) or not rationale.strip():
            raise Void(f"unconditional[{name}] needs a non-empty rationale")
    if set(p["unconditional"]) != set(sreq):
        raise Void(
            "unconditional and startup.required must describe the same set — "
            "every unconditional rule loads at startup and vice versa.\n"
            f"        only in unconditional   : {sorted(set(p['unconditional']) - set(sreq))}\n"
            f"        only in startup.required: {sorted(set(sreq) - set(p['unconditional']))}")

    # --- lazy_required -------------------------------------------------------
    if not isinstance(p["lazy_required"], dict):
        raise Void(f"lazy_required must be an object, "
                   f"got {type(p['lazy_required']).__name__}")
    for name, spec in p["lazy_required"].items():
        want_str(name, "lazy_required key")
        if not isinstance(spec, dict):
            raise Void(f"lazy_required[{name}] must be an object")
        want_int(spec.get("min_occurrences"), f"lazy_required[{name}].min_occurrences", 1)
        pats = want_strlist(spec.get("trigger_must_match"),
                            f"lazy_required[{name}].trigger_must_match")
        if not pats:
            raise Void(f"lazy_required[{name}].trigger_must_match must be non-empty; "
                       f"an unconstrained lazy load proves nothing")
        if name in lforb:
            raise Void(f"{name} is both lazy_required and lazy_forbidden")
        if name in gforb:
            raise Void(f"{name} is both lazy_required and global_forbidden")

    # --- expected_paths ------------------------------------------------------
    if not isinstance(p["expected_paths"], dict):
        raise Void(f"expected_paths must be an object, "
                   f"got {type(p['expected_paths']).__name__}")
    for name, pats in p["expected_paths"].items():
        want_str(name, "expected_paths key")
        got = want_strlist(pats, f"expected_paths[{name}]")
        if not got:
            raise Void(f"expected_paths[{name}] must be non-empty; an empty "
                       f"expected scope is a universal scope")

    # --- triggers ------------------------------------------------------------
    if not isinstance(p["triggers"], dict):
        raise Void(f"triggers must be an object, got {type(p['triggers']).__name__}")
    for trig, spec in p["triggers"].items():
        want_str(trig, "trigger key")
        inside(trig, worktree, f"trigger path {trig!r}")
        if not isinstance(spec, dict):
            raise Void(f"triggers[{trig}] must be an object")
        treq = want_strlist(spec.get("required"), f"triggers[{trig}].required")
        tforb = want_strlist(spec.get("forbidden"), f"triggers[{trig}].forbidden")
        disjoint(treq, tforb, f"triggers[{trig}].required", f"triggers[{trig}].forbidden")
        disjoint(treq, gforb, f"triggers[{trig}].required", "global_forbidden")
        disjoint(treq, lforb, f"triggers[{trig}].required", "lazy_forbidden")
        if p["mode"] == "evaluation-run" and not (worktree / trig).exists():
            raise Void(f"evaluation-run profile registers trigger {trig!r} "
                       f"which does not exist in the worktree")
    return p
