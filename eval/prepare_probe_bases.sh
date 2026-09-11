#!/usr/bin/env bash
#
# prepare_probe_bases.sh — build the three disposable probe worktrees and REGISTER
# their identity in eval/probe_bases.lock.json.
#
#   ./eval/prepare_probe_bases.sh              build the bases and write the lock
#   ./eval/prepare_probe_bases.sh --relock     rewrite the lock ONLY
#
# `--relock` exists because the runtime modules are themselves pinned: correcting
# one of them invalidates the lock without invalidating the probe bases. Relock
# re-reads the EXISTING worktrees and rewrites the lock from them. It clones
# nothing, checks out nothing, applies no treatment and touches no worktree, so
# the registered commits are carried through unchanged rather than rebuilt.
#
# No model request is made and no probe is run. This only clones, applies the
# registered X1 treatment, and writes the lock the runner later enforces against.
#
# WHY A LOCK FILE
#     Immutable inputs have to be COMPARED at run time, not merely recorded. A
#     probe worktree can be perfectly clean and sitting at the wrong commit; a
#     recorded hash would faithfully record the wrong thing. The lock is written
#     once, here, and archived; the runner refuses to start unless the live
#     worktree, settings, profile and verifier all still match it.
#
# The clones are disposable and are never pushed.

set -eu

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE="${PROBE_BASE:-/tmp/eval-probes-2026-08-27}"
LOCK="$REPO/eval/probe_bases.lock.json"
NINE=(CLAUDE.md MEMORY.md README.md CHANGELOG.md .gitignore
      ".claude/**" "quality_reports/**" "templates/**" "guide/**")

# ---------------------------------------------------------------------------
# MODES
#
# --relock            HASH-REFRESH ONLY. Reads the existing lock, preserves its
#                     registered public_source_commit, proves the recorded
#                     ancestry still holds, and rewrites ONLY the runtime and
#                     verifier hashes. It creates no commit, checks out no
#                     revision, clones nothing and applies no treatment.
#
# --rebuild --source <commit> --dest <dir>
#                     Builds NEW bases with NEW identities and a new lock
#                     generation. Requires an EXPLICIT source commit -- never
#                     current HEAD -- and a destination that does not exist.
#
# WHY THE SPLIT EXISTS
#     A previous `--relock` recomputed public_source_commit from current HEAD
#     while carrying the old base commits through unchanged. The result was a
#     lock naming a parent its bases did not descend from: schema-v4.4 recorded
#     public_source_commit d039937 with bases descended from 7b7a46d. From that
#     lock alone the ancestry was unrecoverable and actively misleading. A
#     relock must therefore never touch the source commit, and a deliberate
#     rebuild must be a different, explicitly parameterised operation.
# ---------------------------------------------------------------------------
MODE=""
SRC_ARG=""
DEST_ARG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --relock)  MODE=relock;  shift ;;
    --rebuild) MODE=rebuild; shift ;;
    --source)  SRC_ARG="${2:-}"; shift 2 ;;
    --dest)    DEST_ARG="${2:-}"; shift 2 ;;
    --lock)    LOCK="${2:-}"; shift 2 ;;
    *) echo "  REFUSED: unknown argument $1"; exit 9 ;;
  esac
done

if [ -z "$MODE" ]; then
  echo "  REFUSED: no mode given. A bare invocation used to build bases from"
  echo "           whatever current HEAD happened to be, which is how the"
  echo "           source commit stopped describing the bases. Choose one:"
  echo "             --relock"
  echo "             --rebuild --source <commit> --dest <new-absent-dir>"
  exit 9
fi

[ -z "$(git -C "$REPO" status --porcelain | grep -v '^??' || true)" ] \
  || { echo "  REFUSED: the public repo has uncommitted tracked changes"; exit 9; }

if [ "$MODE" = "rebuild" ]; then
  [ -n "$SRC_ARG" ] \
    || { echo "  REFUSED: --rebuild requires an explicit --source <commit>"; exit 9; }
  git -C "$REPO" cat-file -e "${SRC_ARG}^{commit}" 2>/dev/null \
    || { echo "  REFUSED: --source $SRC_ARG is not a commit in this repository"; exit 9; }
  [ -n "$DEST_ARG" ] \
    || { echo "  REFUSED: --rebuild requires an explicit --dest <new-absent-dir>"; exit 9; }
  [ -e "$DEST_ARG" ] \
    && { echo "  REFUSED: --dest $DEST_ARG already exists. A rebuild never writes"
         echo "           into an existing directory: prior bases and preserved"
         echo "           results live under one."; exit 9; }
  BASE="$DEST_ARG"
  SRC_COMMIT="$(git -C "$REPO" rev-parse "${SRC_ARG}^{commit}")"
  echo "  rebuild: explicit source commit $SRC_COMMIT -> $BASE"
fi

RELOCK=0
[ "$MODE" = "relock" ] && RELOCK=1

# NEVER `rm -rf "$BASE"`. That deleted prior probe bases AND every results/
# attempt beneath them -- including preserved VOID evidence -- on a script whose
# job is only to create. Preparation refuses onto an existing directory instead;
# allocate a new one explicitly, or move the old one aside yourself.
if [ "$RELOCK" = "1" ]; then
  # ---- read the EXISTING lock first; it, not current HEAD, is authoritative --
  [ -f "$LOCK" ] || { echo "  REFUSED: --relock needs an existing lock at $LOCK"; exit 9; }
  SRC_COMMIT="$(python3 -c '
import json,sys
d=json.load(open(sys.argv[1]))
s=d.get("public_source_commit")
if not isinstance(s,str) or not s:
    sys.exit("REFUSED: the lock registers no public_source_commit")
print(s)' "$LOCK")" || { echo "  REFUSED: unreadable lock $LOCK"; exit 9; }
  echo "  registered public source commit: $SRC_COMMIT  (PRESERVED, never current HEAD)"

  for ARM in production x1-baseline x1-treatment; do
    [ -d "$BASE/$ARM/.git" ] || { echo "  REFUSED: --relock needs an existing base at $BASE/$ARM"; exit 9; }
    [ -z "$(git -C "$BASE/$ARM" status --porcelain)" ] \
      || { echo "  REFUSED: $ARM is dirty; --relock will not register an unclean base"; exit 9; }
  done

  P_HEAD="$(git -C "$BASE/production"   rev-parse HEAD)"
  B_HEAD="$(git -C "$BASE/x1-baseline"  rev-parse HEAD)"
  T_HEAD="$(git -C "$BASE/x1-treatment" rev-parse HEAD)"
  P_PARENT="$(git -C "$BASE/production"   rev-parse HEAD^ 2>/dev/null || echo none)"
  T_PARENT="$(git -C "$BASE/x1-treatment" rev-parse HEAD^ 2>/dev/null || echo none)"

  # ---- base identities must be exactly what the lock already registered ------
  python3 - "$LOCK" "$P_HEAD" "$B_HEAD" "$T_HEAD" <<'PY' || exit 9
import json, sys
lock, p, b, t = json.load(open(sys.argv[1])), *sys.argv[2:5]
want = lock.get("bases") or {}
got = {"production": p, "x1-baseline": b, "x1-treatment": t}
bad = [f"{a}: lock {want.get(a,{}).get('commit')} vs worktree {got[a]}"
       for a in got if want.get(a, {}).get("commit") != got[a]]
if bad:
    print("  REFUSED: --relock may not change a base identity:")
    for x in bad: print(f"           {x}")
    sys.exit(9)
PY

  # ---- ancestry the lock asserts must actually hold -------------------------
  FAILED=0
  [ "$P_PARENT" = "$SRC_COMMIT" ] || {
    echo "  REFUSED: ANCESTRY -- production's direct parent is $P_PARENT,"
    echo "           but the lock registers public_source_commit $SRC_COMMIT."
    echo "           This is the schema-v4.4 inconsistency. A relock will not"
    echo "           paper over it, and the historical lock is not rewritten."
    FAILED=1; }
  [ "$B_HEAD" = "$P_HEAD" ] || {
    echo "  REFUSED: ANCESTRY -- x1-baseline $B_HEAD must equal production $P_HEAD"; FAILED=1; }
  [ "$T_PARENT" = "$P_HEAD" ] || {
    echo "  REFUSED: ANCESTRY -- x1-treatment's direct parent is $T_PARENT,"
    echo "           but production is $P_HEAD"; FAILED=1; }
  [ "$FAILED" = "0" ] || exit 9

  # ---- registered design-input identities must be unchanged -----------------
  python3 - "$REPO" "$BASE" "$LOCK" <<'PY' || exit 9
import hashlib, json, pathlib, sys
repo, base, lock_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
sys.path.insert(0, str(repo / "eval"))
import probe_gate
lock = json.load(open(lock_path))
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
bad = []
s = sha(repo / "eval" / "settings.eval.json")
for k in ("settings_sha256", "settings_canonical_sha256"):
    if lock.get(k) and lock[k] != s:
        bad.append(f"{k}: lock {lock[k][:16]}... vs current {s[:16]}...")
for arm, name in probe_gate.PROFILES.items():
    w = (lock.get("profiles") or {}).get(arm)
    g = sha(repo / "eval" / "profiles" / name)
    if w and w != g:
        bad.append(f"profile[{arm}]: lock {w[:16]}... vs current {g[:16]}...")
d = base / "x1-treatment.diff"
w = (lock.get("bases") or {}).get("x1-treatment", {}).get("diff_sha256")
if w:
    if not d.is_file():
        bad.append("treatment diff registered in the lock is absent from disk")
    elif sha(d) != w:
        bad.append(f"treatment diff: lock {w[:16]}... vs current {sha(d)[:16]}...")
if bad:
    print("  REFUSED: --relock may only refresh RUNTIME hashes; these registered")
    print("           design-input identities changed:")
    for x in bad: print(f"           {x}")
    sys.exit(9)
PY

  for ARM in production x1-baseline x1-treatment; do
    echo "  $ARM -> $(git -C "$BASE/$ARM" rev-parse --short HEAD)  (unchanged)"
  done
  echo "  ancestry verified: production^ == registered source; baseline == production;"
  echo "                     treatment^ == production"
elif [ -e "$BASE" ]; then
  echo "  REFUSED: $BASE already exists."
  echo "           Preparation never deletes prior bases or results. Either pass"
  echo "           PROBE_BASE=<new empty dir>, or move the existing one aside"
  echo "           yourself once you are sure nothing under it is still needed."
  exit 9
fi

if [ "$RELOCK" = "0" ]; then
mkdir -p "$BASE"

for ARM in production x1-baseline x1-treatment; do
  WT="$BASE/$ARM"
  git clone -q --no-hardlinks "$REPO" "$WT"        # never --bare
  git -C "$WT" -c advice.detachedHead=false checkout -q "$SRC_COMMIT"
  git -C "$WT" checkout -q -b probe

  cp "$REPO/eval/settings.eval.json" "$WT/.claude/settings.json"
  git -C "$WT" add .claude/settings.json
  if git -C "$WT" ls-files --error-unmatch .claude/settings.local.json >/dev/null 2>&1; then
    git -C "$WT" rm -q --cached .claude/settings.local.json
  fi
  rm -f "$WT/.claude/settings.local.json"
  git -C "$WT" -c user.name=probe -c user.email=p@p \
      commit -q -m "probe base: settings.eval.json verbatim"

  if [ "$ARM" = "x1-treatment" ]; then
    python3 - "$WT" "${NINE[@]}" <<'PY'
import pathlib, sys
wt, paths = pathlib.Path(sys.argv[1]), sys.argv[2:]
p = wt / ".claude/rules/meta-governance.md"
body = p.read_text()
assert not body.startswith("---"), "meta-governance.md already has frontmatter"
p.write_text("---\npaths:\n" + "".join(f'  - "{x}"\n' for x in paths) + "---\n\n" + body)
PY
    git -C "$WT" diff > "$BASE/x1-treatment.diff"
    git -C "$WT" add .claude/rules/meta-governance.md
    git -C "$WT" -c user.name=probe -c user.email=p@p \
        commit -q -m "X1 treatment: the nine registered paths on meta-governance.md"
    python3 "$REPO/scripts/check-rule-scoping.py" \
        --profile "$REPO/eval/profiles/x1-treatment.json" \
        --rules-dir "$WT/.claude/rules" >/dev/null \
      || { echo "  REFUSED: S6 rejects the applied treatment"; exit 9; }
  fi

  echo "  $ARM -> $(git -C "$WT" rev-parse --short HEAD)  clean=$([ -z "$(git -C "$WT" status --porcelain)" ] && echo yes || echo NO)"
done
fi

if [ "$RELOCK" = "1" ]; then
# Relock rewrites ONLY runtime_identity and verifier_identity, starting from the
# EXISTING lock. Every other field -- public_source_commit above all -- is
# carried through byte-for-byte, so a relock cannot restate ancestry.
python3 - "$REPO" "$LOCK" <<'PYR' > "$LOCK.new"
import hashlib, json, pathlib, sys
repo, lock_path = pathlib.Path(sys.argv[1]), sys.argv[2]
sys.path.insert(0, str(repo / "eval"))
import probe_gate
lock = json.load(open(lock_path))
before = dict(lock)
lock["verifier_identity"] = probe_gate.verifier_identity()
lock["runtime_identity"] = probe_gate.runtime_identity()
changed = sorted(k for k in set(before) | set(lock) if before.get(k) != lock.get(k))
assert set(changed) <= {"verifier_identity", "runtime_identity"}, \
    f"relock would change {changed}"
assert lock["public_source_commit"] == before["public_source_commit"]
assert lock["bases"] == before["bases"]
print(json.dumps(lock, indent=2))
PYR
mv "$LOCK.new" "$LOCK"
echo "  relock: refreshed verifier_identity and runtime_identity only"
else
python3 - "$REPO" "$BASE" "$SRC_COMMIT" > "$LOCK" <<'PY'
import hashlib, json, pathlib, subprocess, sys
repo, base, src = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
sys.path.insert(0, str(repo / "eval"))
import probe_gate                                   # reuse ONE identity function
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
head = lambda w: subprocess.run(["git", "-C", str(w), "rev-parse", "HEAD"],
                                capture_output=True, text=True).stdout.strip()
pin = json.loads((repo / "eval" / "execution_pin.json").read_text())
arms = ["production", "x1-baseline", "x1-treatment"]
lock = {
  "schema_version": "1.0.0",
  "note": ("Registered identity of the three disposable probe bases. The runner "
           "COMPARES against this before every probe; a clean worktree at the "
           "wrong commit is VOID."),
  "public_source_commit": src,
  "base_dir": str(base),
  "bases": {a: {"commit": head(base / a),
                "diff_sha256": (sha(base / "x1-treatment.diff")
                                if a == "x1-treatment" else None)} for a in arms},
  "settings_sha256": sha(repo / "eval" / "settings.eval.json"),
  "profiles": {a: sha(repo / "eval" / "profiles" / probe_gate.PROFILES[a]) for a in arms},
  "verifier_identity": probe_gate.verifier_identity(),
  # every component that executes during a probe and can change its verdict
  "runtime_identity": probe_gate.runtime_identity(),
  "settings_canonical_sha256": sha(repo / "eval" / "settings.eval.json"),
  "claude_version": pin["claude_version_number"],
  "claude_sha256": pin["sha256"],
}
print(json.dumps(lock, indent=2))
PY
fi

echo "  wrote $LOCK"
for ARM in production x1-baseline x1-treatment; do
  printf '  gate check %-13s ' "$ARM"
  python3 "$REPO/eval/probe_gate.py" check-inputs --arm "$ARM" \
      --worktree "$BASE/$ARM" >/dev/null 2>&1 && echo "OK" || echo "FAILED"
done
