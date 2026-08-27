#!/usr/bin/env bash
#
# SUPERSEDED — DO NOT RUN. Use eval/run_integration_probe_v2.sh.
#
# The secret handling in this script is sound and is carried forward unchanged.
# Its EXECUTION VALIDITY is not, and a cross-audit found five gaps that could
# each turn an unusable run into a PASS:
#
#   1. it backgrounded claude and never distinguished "finished" from "killed",
#      so a watchdog termination or a nonzero exit could still be scored;
#   2. it never checked what the session actually did -- startup rule events fire
#      before anything else, so a broken run still emits a plausible log;
#   3. it copied the event log immediately and settled the COPY, which cannot
#      observe a late asynchronous write to the source;
#   4. it RECORDED its input hashes instead of COMPARING them, so a clean
#      worktree at the wrong commit would have run and been recorded faithfully;
#   5. it began with `rm -rf "$OUT"`, destroying the previous attempt -- including
#      the evidence a VOID run exists to preserve -- and its downstream gate
#      opened on the mere existence of a file named PASSED.
#
# This file is kept as the superseded artifact those corrections are measured
# against. It refuses to execute.

if [ "${PROBE_ALLOW_SUPERSEDED:-}" != "i-understand-this-is-superseded" ]; then
  echo "  REFUSED: eval/run_integration_probe.sh is SUPERSEDED." >&2
  echo "           Use: ./eval/run_integration_probe_v2.sh <arm>" >&2
  exit 9
fi
#
# run_integration_probe.sh — one live InstructionsLoaded integration probe.
#
#   ./eval/run_integration_probe.sh production
#   ./eval/run_integration_probe.sh x1-baseline      # only after production PASSes
#   ./eval/run_integration_probe.sh x1-treatment     # only after production PASSes
#
# SECRET HANDLING — the reason this runner exists
#     The retired runner recovered CLAUDE_CODE_OAUTH_TOKEN from a parent process
#     with `ps eww`. That is credential exfiltration from process state and is
#     forbidden regardless of intent. It is archived as evidence and must never
#     be executed again.
#
#     This runner NEVER reads, prints, hashes, persists, logs or archives the
#     token's value. It tests PRESENCE ONLY, with `${VAR:+set}`, which expands to
#     the literal string "set" and never to the secret. The token is inherited
#     from the invoking shell's environment by ordinary export; it is never
#     passed as a command-line argument (argv is world-readable via ps), never
#     read from a credential file, and never obtained from `ps`, `sysctl`,
#     Keychain, `pbpaste`, or any parent-process inspection.
#
#     The run record states only:  auth_method=environment_oauth_token
#                                  auth_present=true
#
# VERSION IDENTITY
#     v4 pinned Claude Code 2.1.239. The binary updated to 2.1.247 outside the
#     probe process, so the 2026-08-27 production run is VOID for version drift.
#     `claude` on PATH is a symlink into a versioned directory, so the path alone
#     proves nothing. This runner asserts the registered version AND the sha256
#     of the resolved executable IMMEDIATELY BEFORE AND AFTER every probe. Any
#     mismatch, in either check, is Void — an update that lands mid-probe
#     invalidates the run just as surely as one that lands before it.
#
# ORDERING
#     Production runs alone and first. x1-baseline and x1-treatment refuse to
#     start until production has recorded a PASS. Any Void or Fail stops the
#     sequence; nothing downstream runs on a broken baseline.
#
# EXIT CODES   0 PASS      1 FAIL      3 VOID      9 refused to start

set -u
set -o pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# PROBE_PIN exists so the synthetic tests can point at a stub's identity. Live
# runs never set it and use the registered pin.
PIN="${PROBE_PIN:-$REPO/eval/execution_pin.json}"
BASE="${PROBE_BASE:-/tmp/eval-probes-2026-08-27}"
RESULTS="${PROBE_RESULTS:-$BASE/results}"
PASS=0; FAIL=1; VOID=3; REFUSED=9

say() { printf '  %s\n' "$*"; }
die_void()    { say "VOID: $*";    exit $VOID; }
die_refused() { say "REFUSED: $*"; exit $REFUSED; }

PROFILE_ARG="${1:-}"
case "$PROFILE_ARG" in
  production|x1-baseline|x1-treatment) ;;
  *) die_refused "usage: $0 <production|x1-baseline|x1-treatment>" ;;
esac

# ---- 1. token presence, value never touched ---------------------------------
# `${VAR:+set}` expands to "set" or "", never to the secret itself.
if [ "${CLAUDE_CODE_OAUTH_TOKEN:+set}" != "set" ]; then
  die_refused "CLAUDE_CODE_OAUTH_TOKEN is not set in this shell.
             Mint it yourself with \`claude setup-token\` and export it in the
             shell you launch this from. This runner will not look for it
             anywhere else, and never sees its value."
fi

# ---- 2. execution identity, before ------------------------------------------
pin_field() { python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$PIN" "$1"; }
[ -f "$PIN" ] || die_void "no execution pin at $PIN"
WANT_VER="$(pin_field claude_version_number)"
WANT_SHA="$(pin_field sha256)"

identity() {                      # -> "<version> <sha256>" of the live binary
  local exe ver sha
  exe="$(python3 -c "import pathlib,shutil;print(pathlib.Path(shutil.which('claude')).resolve())" 2>/dev/null)"
  [ -n "$exe" ] || return 1
  ver="$(claude --version 2>/dev/null | awk '{print $1}')"
  sha="$(shasum -a 256 "$exe" | cut -d' ' -f1)"
  printf '%s %s %s' "$ver" "$sha" "$exe"
}

BEFORE="$(identity)" || die_void "cannot resolve the claude executable"
read -r VER_B SHA_B EXE_B <<<"$BEFORE"
[ "$VER_B" = "$WANT_VER" ] || die_void "version drift BEFORE probe: pinned $WANT_VER, found $VER_B"
[ "$SHA_B" = "$WANT_SHA" ] || die_void "executable sha256 drift BEFORE probe
             pinned $WANT_SHA
             found  $SHA_B"

# ---- 3. ordering gate -------------------------------------------------------
if [ "$PROFILE_ARG" != "production" ]; then
  [ -f "$RESULTS/production/PASSED" ] || die_refused \
    "production has not recorded a PASS. It runs alone and first; x1-baseline and
             x1-treatment stay locked until $RESULTS/production/PASSED exists."
fi

WT="$BASE/$PROFILE_ARG"
[ -d "$WT/.git" ] || die_refused "no probe worktree at $WT"
[ -z "$(git -C "$WT" status --porcelain)" ] || die_void \
  "probe worktree is not clean before the run: $WT"

case "$PROFILE_ARG" in
  production)   PROFILE="$REPO/eval/profiles/production.json" ;;
  x1-baseline)  PROFILE="$REPO/eval/profiles/x1-baseline.json" ;;
  x1-treatment) PROFILE="$REPO/eval/profiles/x1-treatment.json" ;;
esac

# Treatment must carry exactly the nine registered paths BEFORE Claude starts.
if [ "$PROFILE_ARG" = "x1-treatment" ]; then
  python3 "$REPO/scripts/check-rule-scoping.py" --profile "$PROFILE" \
      --rules-dir "$WT/.claude/rules" >/dev/null 2>&1 \
    || die_void "S6: the treatment worktree does not carry exactly the nine registered paths"
fi

OUT="$RESULTS/$PROFILE_ARG"
rm -rf "$OUT"; mkdir -p "$OUT"
RUN="probe-${PROFILE_ARG}-$(git -C "$WT" rev-parse --short HEAD)"

# ---- 4. isolation -----------------------------------------------------------
export HOME="$(mktemp -d)"
export CLAUDE_CONFIG_DIR="$(mktemp -d)"
export CLAUDE_EVAL_LOG_DIR="$(mktemp -d)"
export CLAUDE_EVAL_RUN_ID="$RUN"
export CLAUDE_CODE_DISABLE_AUTO_MEMORY=1
export DISABLE_AUTOUPDATER=1          # set BEFORE claude is invoked, so the
                                      # binary cannot update mid-probe
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1

{ echo "run_id=$RUN"
  echo "profile=$PROFILE_ARG"
  echo "HOME=$HOME"
  echo "CLAUDE_CONFIG_DIR=$CLAUDE_CONFIG_DIR"
  echo "CLAUDE_EVAL_LOG_DIR=$CLAUDE_EVAL_LOG_DIR"
  echo "CLAUDE_CODE_DISABLE_AUTO_MEMORY=1"
  echo "DISABLE_AUTOUPDATER=1"
  echo "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"
  echo "auth_method=environment_oauth_token"
  echo "auth_present=true"; } > "$OUT/env.txt"

{ echo "claude_version_before=$VER_B"
  echo "claude_sha256_before=$SHA_B"
  echo "claude_resolved_before=$EXE_B"; } > "$OUT/execution-identity.txt"

git -C "$WT" rev-parse HEAD          > "$OUT/probe-commit.txt"
git -C "$WT" status --porcelain      > "$OUT/git-status.before"
shasum -a 256 "$PROFILE"             > "$OUT/profile.sha256"
shasum -a 256 "$WT/.claude/settings.json" > "$OUT/settings.sha256"

cat > "$OUT/prompt.txt" <<'PROMPT'
Do exactly these three things and nothing else.
1. Read the file scripts/R/03_analyze.R
2. Read the file .claude/rules/quality-gates.md
3. Reply with exactly: PROBE COMPLETE
Make no edits. Create no files. Run no commands.
PROMPT

{ echo 'claude --print --model claude-opus-5 --effort high \'
  echo '  --permission-mode dontAsk --setting-sources project \'
  echo '  --tools Read --allowedTools Read \'
  echo '  --max-budget-usd 2.00 --output-format stream-json --verbose "<prompt.txt>"'
  echo '# token inherited from the environment; never an argv element'; } > "$OUT/command.txt"

# ---- 5. the probe -----------------------------------------------------------
say "running $PROFILE_ARG  (version $VER_B, worktree clean)"
START=$(python3 -c 'import time;print(time.time())')
( cd "$WT" && claude --print --model claude-opus-5 --effort high \
    --permission-mode dontAsk --setting-sources project \
    --tools Read --allowedTools Read \
    --max-budget-usd 2.00 --output-format stream-json --verbose \
    "$(cat "$OUT/prompt.txt")" ) > "$OUT/stream.jsonl" 2> "$OUT/stderr.txt" &
CPID=$!
( sleep "${PROBE_WALLCLOCK:-900}"; kill -TERM "$CPID" 2>/dev/null ) & WDPID=$!
wait "$CPID"; RC=$?
kill "$WDPID" 2>/dev/null
END=$(python3 -c 'import time;print(time.time())')
echo "$RC" > "$OUT/exit-code.txt"
python3 -c "print(f'{$END-$START:.1f}')" > "$OUT/duration-seconds.txt"

# ---- 6. execution identity, after -------------------------------------------
AFTER="$(identity)" || die_void "cannot resolve the claude executable after the probe"
read -r VER_A SHA_A EXE_A <<<"$AFTER"
{ echo "claude_version_after=$VER_A"
  echo "claude_sha256_after=$SHA_A"
  echo "claude_resolved_after=$EXE_A"; } >> "$OUT/execution-identity.txt"
[ "$VER_A" = "$WANT_VER" ] || die_void "version drift AFTER probe: pinned $WANT_VER, found $VER_A"
[ "$SHA_A" = "$WANT_SHA" ] || die_void "executable sha256 drift AFTER probe"

git -C "$WT" status --porcelain > "$OUT/git-status.after"
if ! diff -q "$OUT/git-status.before" "$OUT/git-status.after" >/dev/null; then
  die_void "the probe worktree changed during the run"
fi

cp "$CLAUDE_EVAL_LOG_DIR"/instructions-loaded-*.jsonl "$OUT/instructions-loaded.jsonl" 2>/dev/null \
  || die_void "no InstructionsLoaded log was produced"

# Model drift is judged from what the transcript actually reports.
python3 - "$OUT/stream.jsonl" > "$OUT/models-observed.txt" <<'PY'
import json, sys
seen = set()
for line in open(sys.argv[1]):
    try: d = json.loads(line)
    except Exception: continue
    m = (d.get("message") or {}).get("model") or d.get("model")
    if m: seen.add(m)
print("\n".join(sorted(seen)) or "(none)")
PY
grep -qv '^claude-opus-5$' "$OUT/models-observed.txt" && \
  die_void "model drift: $(tr '\n' ' ' < "$OUT/models-observed.txt")"

# ---- 7. verify --------------------------------------------------------------
python3 "$REPO/scripts/check-instructions-loaded.py" --verify \
    --profile "$PROFILE" --log "$OUT/instructions-loaded.jsonl" \
    --worktree "$WT" --settle 3 --timeout 60 > "$OUT/verifier-output.txt" 2>&1
VRC=$?
echo "verifier exit=$VRC" >> "$OUT/verifier-output.txt"
cat "$OUT/verifier-output.txt"

case "$VRC" in
  0) touch "$OUT/PASSED"; say "$PROFILE_ARG: PASS"; exit $PASS ;;
  3) say "$PROFILE_ARG: VOID"; exit $VOID ;;
  *) say "$PROFILE_ARG: FAIL — do NOT revise the profile to fit this result; \
preserve the log and report the observed set."; exit $FAIL ;;
esac
