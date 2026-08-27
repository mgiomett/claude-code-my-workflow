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

RELOCK=0
[ "${1:-}" = "--relock" ] && RELOCK=1

SRC_COMMIT="$(git -C "$REPO" rev-parse HEAD)"
echo "  public source commit: $SRC_COMMIT"
[ -z "$(git -C "$REPO" status --porcelain | grep -v '^??' || true)" ] \
  || { echo "  REFUSED: the public repo has uncommitted tracked changes"; exit 9; }

# NEVER `rm -rf "$BASE"`. That deleted prior probe bases AND every results/
# attempt beneath them -- including preserved VOID evidence -- on a script whose
# job is only to create. Preparation refuses onto an existing directory instead;
# allocate a new one explicitly, or move the old one aside yourself.
if [ "$RELOCK" = "1" ]; then
  for ARM in production x1-baseline x1-treatment; do
    [ -d "$BASE/$ARM/.git" ] || { echo "  REFUSED: --relock needs an existing base at $BASE/$ARM"; exit 9; }
    [ -z "$(git -C "$BASE/$ARM" status --porcelain)" ] \
      || { echo "  REFUSED: $ARM is dirty; --relock will not register an unclean base"; exit 9; }
    echo "  $ARM -> $(git -C "$BASE/$ARM" rev-parse --short HEAD)  (unchanged)"
  done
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

echo "  wrote $LOCK"
for ARM in production x1-baseline x1-treatment; do
  printf '  gate check %-13s ' "$ARM"
  python3 "$REPO/eval/probe_gate.py" check-inputs --arm "$ARM" \
      --worktree "$BASE/$ARM" >/dev/null 2>&1 && echo "OK" || echo "FAILED"
done
