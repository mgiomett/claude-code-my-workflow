#!/usr/bin/env python3
"""
test_relock.py — synthetic tests for prepare_probe_bases.sh --relock / --rebuild.

    python3 eval/test_relock.py

Everything runs inside temporary clones and temporary base directories. No real
probe base, no real lock and no registered artifact is touched, and no model
request is made.

WHAT IS BEING GUARDED
    A previous `--relock` recomputed `public_source_commit` from current HEAD
    while carrying the old base commits through unchanged, producing a lock that
    named a parent its bases did not descend from (schema-v4.4: source d039937,
    bases descended from 7b7a46d). From that lock alone the ancestry was
    unrecoverable. So a relock must:

      * preserve the registered source commit, whatever HEAD says;
      * prove production^ == source, baseline == production, treatment^ ==
        production;
      * refuse on any ancestry or identity mismatch;
      * refresh runtime hashes ONLY -- no clone, checkout, commit or treatment.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent

PASS = FAIL = 0
FAILED: list[str] = []


def case(name: str, fn) -> None:
    global PASS, FAIL
    try:
        ok = fn()
    except Exception as e:                                    # noqa: BLE001
        ok, name = False, f"{name}  [raised {type(e).__name__}: {e}]"
    if ok:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        FAILED.append(name)
        print(f"  FAIL  {name}")


def g(cwd, *a, check=False):
    r = subprocess.run(["git", "-C", str(cwd), *a], capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(a)} failed: {r.stderr[:200]}")
    return r


def sha(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def build_fixture(d: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, dict]:
    """A clean clone of the working tree under test, plus synthetic bases + lock.

    The script refuses to run against a repo with uncommitted tracked changes, so
    the clone commits the current working state; that is the version under test.
    """
    src = d / "repo"
    g(REPO, "clone", "-q", "--no-hardlinks", str(REPO), str(src), check=True)
    # carry the WORKING TREE version of the files under test into the clone
    under_test = ("eval/prepare_probe_bases.sh", "eval/probe_gate.py")
    for rel in under_test:
        shutil.copy2(REPO / rel, src / rel)
    # explicit staging only; blanket staging is forbidden repo-wide
    g(src, "add", *under_test)
    g(src, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "under test")
    S = g(src, "rev-parse", "HEAD", check=True).stdout.strip()

    base = d / "bases"
    base.mkdir()
    prod = base / "production"
    g(src, "clone", "-q", "--no-hardlinks", str(src), str(prod), check=True)
    g(prod, "-c", "advice.detachedHead=false", "checkout", "-q", S)
    g(prod, "checkout", "-q", "-b", "probe")
    shutil.copy2(src / "eval/settings.eval.json", prod / ".claude/settings.json")
    g(prod, "add", ".claude/settings.json")
    env = {**os.environ, "GIT_AUTHOR_DATE": "1700000000 +0000",
           "GIT_COMMITTER_DATE": "1700000000 +0000"}
    subprocess.run(["git", "-C", str(prod), "-c", "user.name=probe", "-c", "user.email=p@p",
                    "commit", "-q", "-m", "probe base: settings.eval.json verbatim"],
                   env=env, capture_output=True)
    P = g(prod, "rev-parse", "HEAD", check=True).stdout.strip()

    # baseline is a copy, so its HEAD is byte-identical to production's
    g(base, "clone", "-q", "--no-hardlinks", str(prod), str(base / "x1-baseline"), check=True)
    g(base / "x1-baseline", "-c", "advice.detachedHead=false", "checkout", "-q", P)

    treat = base / "x1-treatment"
    g(base, "clone", "-q", "--no-hardlinks", str(prod), str(treat), check=True)
    g(treat, "-c", "advice.detachedHead=false", "checkout", "-q", P)
    g(treat, "checkout", "-q", "-b", "probe2")
    mg = treat / ".claude/rules/meta-governance.md"
    nine = ["CLAUDE.md", "MEMORY.md", "README.md", "CHANGELOG.md", ".gitignore",
            ".claude/**", "quality_reports/**", "templates/**", "guide/**"]
    mg.write_text("---\npaths:\n" + "".join(f'  - "{x}"\n' for x in nine) + "---\n\n"
                  + mg.read_text())
    diff = g(treat, "diff").stdout
    (base / "x1-treatment.diff").write_text(diff)
    g(treat, "add", ".claude/rules/meta-governance.md")
    subprocess.run(["git", "-C", str(treat), "-c", "user.name=probe", "-c", "user.email=p@p",
                    "commit", "-q", "-m", "X1 treatment: the nine registered paths on meta-governance.md"],
                   env=env, capture_output=True)
    T = g(treat, "rev-parse", "HEAD", check=True).stdout.strip()

    sys.path.insert(0, str(src / "eval"))
    for m in ("probe_gate",):
        sys.modules.pop(m, None)
    import probe_gate                                          # noqa: E402
    lock = {
        "schema_version": "1.0.0",
        "note": "synthetic fixture lock",
        "public_source_commit": S,
        "base_dir": str(base),
        "bases": {"production": {"commit": P, "diff_sha256": None},
                  "x1-baseline": {"commit": P, "diff_sha256": None},
                  "x1-treatment": {"commit": T,
                                   "diff_sha256": sha(base / "x1-treatment.diff")}},
        "settings_sha256": sha(src / "eval/settings.eval.json"),
        "settings_canonical_sha256": sha(src / "eval/settings.eval.json"),
        "profiles": {a: sha(src / "eval/profiles" / n) for a, n in probe_gate.PROFILES.items()},
        "verifier_identity": {"stale": "value"},
        "runtime_identity": {"stale": "value"},
        "claude_version": "x", "claude_sha256": "y",
    }
    lp = d / "lock.json"
    lp.write_text(json.dumps(lock, indent=2) + "\n")
    return src, base, {"S": S, "P": P, "T": T, "lock": lp}


def relock(src: pathlib.Path, base: pathlib.Path, lock: pathlib.Path):
    return subprocess.run(
        ["bash", str(src / "eval/prepare_probe_bases.sh"), "--relock", "--lock", str(lock)],
        capture_output=True, text=True, env={**os.environ, "PROBE_BASE": str(base)})


# 1 ---------------------------------------------------------------------------
def t_consistent():
    with tempfile.TemporaryDirectory() as d:
        src, base, f = build_fixture(pathlib.Path(d))
        r = relock(src, base, f["lock"])
        after = json.loads(f["lock"].read_text())
        return (r.returncode == 0
                and after["public_source_commit"] == f["S"]
                and after["bases"]["production"]["commit"] == f["P"]
                and after["bases"]["x1-baseline"]["commit"] == f["P"]
                and after["bases"]["x1-treatment"]["commit"] == f["T"]
                and after["runtime_identity"] != {"stale": "value"}
                and after["verifier_identity"] != {"stale": "value"})


case("1 a consistent relock preserves the source commit and all base commits,"
     " refreshing only runtime hashes", t_consistent)


# 2 ---------------------------------------------------------------------------
def t_head_drift():
    with tempfile.TemporaryDirectory() as d:
        src, base, f = build_fixture(pathlib.Path(d))
        (src / "DRIFT.md").write_text("moves HEAD forward\n")
        g(src, "add", "DRIFT.md")
        g(src, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "drift")
        new_head = g(src, "rev-parse", "HEAD").stdout.strip()
        r = relock(src, base, f["lock"])
        after = json.loads(f["lock"].read_text())
        return (r.returncode == 0 and new_head != f["S"]
                and after["public_source_commit"] == f["S"])


case("2 current-HEAD drift cannot alter the registered source commit", t_head_drift)


# 3 ---------------------------------------------------------------------------
def _mismatch(mutate) -> bool:
    with tempfile.TemporaryDirectory() as d:
        src, base, f = build_fixture(pathlib.Path(d))
        mutate(src, base, f)
        before = f["lock"].read_bytes()
        r = relock(src, base, f["lock"])
        return r.returncode == 9 and f["lock"].read_bytes() == before


def _m_source(src, base, f):
    lock = json.loads(f["lock"].read_text())
    lock["public_source_commit"] = "0" * 40         # the schema-v4.4 shape
    f["lock"].write_text(json.dumps(lock, indent=2))


def _m_baseline(src, base, f):
    g(base / "x1-baseline", "-c", "advice.detachedHead=false", "checkout", "-q", f["S"])
    lock = json.loads(f["lock"].read_text())
    lock["bases"]["x1-baseline"]["commit"] = f["S"]
    f["lock"].write_text(json.dumps(lock, indent=2))


def _m_treatment(src, base, f):
    g(base / "x1-treatment", "-c", "advice.detachedHead=false", "checkout", "-q", f["S"])
    lock = json.loads(f["lock"].read_text())
    lock["bases"]["x1-treatment"]["commit"] = f["S"]
    f["lock"].write_text(json.dumps(lock, indent=2))


def _m_identity(src, base, f):
    lock = json.loads(f["lock"].read_text())
    lock["settings_sha256"] = "0" * 64
    f["lock"].write_text(json.dumps(lock, indent=2))


case("3 ancestry mismatch: production^ != registered source REFUSES",
     lambda: _mismatch(_m_source))
case("4 ancestry mismatch: baseline != production REFUSES",
     lambda: _mismatch(_m_baseline))
case("5 ancestry mismatch: treatment^ != production REFUSES",
     lambda: _mismatch(_m_treatment))
case("6 registered design-input identity change REFUSES",
     lambda: _mismatch(_m_identity))


# 7 ---------------------------------------------------------------------------
def t_dirty():
    with tempfile.TemporaryDirectory() as d:
        src, base, f = build_fixture(pathlib.Path(d))
        (base / "production" / "README.md").write_text("dirtied\n")
        before = f["lock"].read_bytes()
        r = relock(src, base, f["lock"])
        return (r.returncode == 9 and "dirty" in (r.stdout + r.stderr)
                and f["lock"].read_bytes() == before)


case("7 a dirty worktree REFUSES", t_dirty)


# 8 ---------------------------------------------------------------------------
def t_no_mutation():
    """Relock must perform no checkout, commit, clone or treatment application."""
    with tempfile.TemporaryDirectory() as d:
        src, base, f = build_fixture(pathlib.Path(d))
        def snap():
            return {a: (g(base / a, "rev-parse", "HEAD").stdout.strip(),
                        g(base / a, "rev-list", "--count", "HEAD").stdout.strip(),
                        g(base / a, "status", "--porcelain").stdout,
                        sha(base / a / ".claude/rules/meta-governance.md"))
                    for a in ("production", "x1-baseline", "x1-treatment")}
        before = snap()
        before_dirs = sorted(p.name for p in base.iterdir())
        r = relock(src, base, f["lock"])
        return (r.returncode == 0 and snap() == before
                and sorted(p.name for p in base.iterdir()) == before_dirs)


case("8 relock performs no checkout, commit, clone or treatment application",
     t_no_mutation)


# 9 ---------------------------------------------------------------------------
def t_rebuild_guards():
    with tempfile.TemporaryDirectory() as d:
        src, base, f = build_fixture(pathlib.Path(d))
        sh = str(src / "eval/prepare_probe_bases.sh")
        def run(*a):
            return subprocess.run(["bash", sh, *a], capture_output=True, text=True,
                                  env={**os.environ, "PROBE_BASE": str(base)})
        no_src = run("--rebuild")
        no_dest = run("--rebuild", "--source", f["S"])
        exists = run("--rebuild", "--source", f["S"], "--dest", str(base))
        bare = run()
        return (no_src.returncode == 9 and "--source" in no_src.stdout
                and no_dest.returncode == 9 and "--dest" in no_dest.stdout
                and exists.returncode == 9 and "already exists" in exists.stdout
                and bare.returncode == 9 and "no mode given" in bare.stdout)


case("9 rebuild requires an explicit source, requires a dest, and refuses an"
     " existing dest; a bare invocation refuses", t_rebuild_guards)


print()
print(f"  {PASS}/{PASS + FAIL} cases behaved as specified")
for x in FAILED:
    print(f"    FAILED: {x}")
sys.exit(0 if FAIL == 0 else 1)
