#!/usr/bin/env bash
#
# run_integration_probe_v2.sh — one live InstructionsLoaded integration probe.
#
#   ./eval/run_integration_probe_v2.sh production
#   ./eval/run_integration_probe_v2.sh x1-baseline    # only on a valid production receipt
#   ./eval/run_integration_probe_v2.sh x1-treatment   # only on a valid production receipt
#
# Supersedes eval/run_integration_probe.sh, whose secret handling was sound but
# whose execution validity was not. Five gaps are closed here.
#
# 1. SUBPROCESS AND WATCHDOG ARE TRACKED, NOT ASSUMED
#    v1 backgrounded claude and never distinguished "finished" from "killed".
#    The child's exit code is always captured and the watchdog records whether it
#    fired. A watchdog kill, a nonzero exit, a budget stop, an auth failure or an
#    incomplete result is VOID with a machine-readable reason and can never reach
#    PASS scoring.
#
# 2. THE EXECUTION CONTRACT IS CHECKED INDEPENDENTLY
#    The verifier scores rule-loading events; it cannot tell whether the session
#    did the probe. Startup events fire before anything else, so a broken run
#    still emits a plausible log. eval/probe_contract.py parses the transcript
#    itself and requires exactly two Read calls, in the exact registered order,
#    no other tool call, a successful non-error result, the exact final text, one
#    model, and the turn and budget conditions. A deviation makes the probe
#    UNINTERPRETABLE, which is VOID -- never PASS, and never FAIL either, because
#    FAIL is reserved for a run that genuinely happened and disagreed.
#
# 3. THE SOURCE LOG IS SETTLED, NOT A COPY OF IT
#    InstructionsLoaded runs asynchronously, so events can still arrive after the
#    process exits. v1 copied immediately and settled the copy, which cannot
#    observe a late write to the source. The SOURCE log is now polled until it
#    exists and its size is unchanged for the settlement interval; only then is it
#    copied. Absence, timeout, continued growth or malformed JSON is VOID.
#
# 4. IMMUTABLE INPUTS ARE COMPARED, NOT RECORDED
#    v1 hashed its inputs into the record. A clean worktree at the WRONG commit
#    would have been recorded faithfully and run anyway. eval/probe_gate.py now
#    compares the commit, the settings hash and byte parity, the profile hash,
#    the verifier hash and every transitive local module it imports, and the S6
#    treatment state, against eval/probe_bases.lock.json.
#
# 5. ATTEMPTS ARE PRESERVED
#    v1 began with `rm -rf "$OUT"`, destroying the previous attempt -- including
#    the evidence a VOID run is kept for. Every attempt now gets its own
#    directory and nothing is ever overwritten or deleted. The downstream gate
#    opens only on a PASS RECEIPT whose pin, profile, verifier, settings and
#    commit still match today's; a stale file named PASSED opens nothing.
#
# SECRET HANDLING (unchanged from v1, which was sound)
#    CLAUDE_CODE_OAUTH_TOKEN must already exist in the launching shell and is
#    inherited by ordinary export. Presence is tested with ${VAR:+set}, which
#    expands to the literal "set" and never to the secret. Its value is never
#    read, printed, inspected, hashed, persisted, logged or archived, never an
#    argv element, and never obtained from ps, sysctl, Keychain, pbpaste,
#    parent-process inspection or a credential file.
#
# EXIT CODES   0 PASS      1 FAIL      3 VOID      9 refused to start

set -u
set -o pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# ---- override lockout --------------------------------------------------------
# Every PROBE_* variable exists so the synthetic suite can drive a guard path
# with a stub. In a LIVE run each one is an escape hatch: PROBE_PIN forges the
# executable identity, PROBE_LOCK forges the immutable inputs, PROBE_BASE and
# PROBE_RESULTS redirect the evidence, and the three timing variables can shrink
# a watchdog or a settlement window to nothing. A live probe therefore REFUSES if
# any of them is set. The test suite opts in explicitly, and the future
# production command needs no override at all.
PROBE_OVERRIDES="PROBE_PIN PROBE_LOCK PROBE_BASE PROBE_RESULTS PROBE_WALLCLOCK PROBE_SETTLE PROBE_SETTLE_CEILING"
TEST_MODE_TOKEN="synthetic-suite-only-not-a-live-run"
if [ "${PROBE_TEST_MODE:-}" = "$TEST_MODE_TOKEN" ]; then
  PROBE_IS_TEST=1
else
  PROBE_IS_TEST=0
  if [ -n "${PROBE_TEST_MODE:-}" ]; then
    echo "  REFUSED: PROBE_TEST_MODE is set but does not carry the test-only token." >&2
    exit 9
  fi
  _set=""
  for v in $PROBE_OVERRIDES; do
    eval "val=\${$v:+set}"
    [ "${val:-}" = "set" ] && _set="$_set $v"
  done
  if [ -n "$_set" ]; then
    echo "  REFUSED: test override(s) present in a live run:$_set" >&2
    echo "           A live probe must run on the registered pin, lock, base and" >&2
    echo "           timings. Unset them, or use the synthetic suite." >&2
    exit 9
  fi
fi

PIN="${PROBE_PIN:-$REPO/eval/execution_pin.json}"
BASE="${PROBE_BASE:-/tmp/eval-probes-2026-08-27}"
RESULTS="${PROBE_RESULTS:-$BASE/results}"
SETTLE="${PROBE_SETTLE:-5}"          # seconds of unchanged size
CEILING="${PROBE_SETTLE_CEILING:-120}"   # seconds before settlement gives up
WALLCLOCK="${PROBE_WALLCLOCK:-900}"
PASS=0; FAIL=1; VOID=3; REFUSED=9

say() { printf '  %s\n' "$*"; }
OUT=""                                # set once the attempt dir exists
note_void() {                         # record the reason mechanically
  [ -n "$OUT" ] && printf '%s\n' "$1" >> "$OUT/VOID-REASONS.txt"
  say "VOID: $1"
}
die_void()    { note_void "$*"; [ -n "$OUT" ] && echo VOID > "$OUT/VERDICT.txt"; exit $VOID; }
die_refused() { say "REFUSED: $*"; exit $REFUSED; }

ARM="${1:-}"
case "$ARM" in
  production|x1-baseline|x1-treatment) ;;
  *) die_refused "usage: $0 <production|x1-baseline|x1-treatment>" ;;
esac

# ---- 1. token presence; the value is never touched --------------------------
[ "${CLAUDE_CODE_OAUTH_TOKEN:+set}" = "set" ] || die_refused \
  "CLAUDE_CODE_OAUTH_TOKEN is not set in this shell. Mint it yourself with
             \`claude setup-token\` and export it in the shell you launch this
             from. This runner looks nowhere else and never sees its value."

# ---- attempt allocation, BEFORE anything that can be Void -------------------
# The attempt directory used to be created after the pin and input checks, so a
# Void from executable drift or immutable-input drift left no record at all --
# the very Voids most worth preserving. It is allocated first now, so every Void
# is written down. Token absence, a bad argument and an unprepared worktree stay
# REFUSED and deliberately create no attempt: nothing was attempted.
alloc_attempt() {
  mkdir -p "$RESULTS/$ARM"
  N=1
  while [ -e "$RESULTS/$ARM/attempt-$(printf '%03d' $N)" ]; do N=$((N+1)); done
  OUT="$RESULTS/$ARM/attempt-$(printf '%03d' $N)"
  mkdir -p "$OUT"                      # a prior attempt is evidence; never removed
  RUN="probe-${ARM}-$(printf '%03d' $N)"
  say "attempt $OUT"
}

# ---- 2. execution identity, BEFORE ------------------------------------------
WT="$BASE/$ARM"
[ -d "$WT/.git" ] || die_refused "no probe worktree at $WT (run eval/prepare_probe_bases.sh)"

alloc_attempt
[ -f "$PIN" ] || die_void "PIN_ABSENT: no execution pin at $PIN"
pin_field() { python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$PIN" "$1"; }
WANT_VER="$(pin_field claude_version_number)"
WANT_SHA="$(pin_field sha256)"

identity() {
  local exe ver sha
  exe="$(python3 -c "import pathlib,shutil;print(pathlib.Path(shutil.which('claude')).resolve())" 2>/dev/null)" || return 1
  [ -n "$exe" ] || return 1
  ver="$(claude --version 2>/dev/null | awk '{print $1}')"
  sha="$(shasum -a 256 "$exe" | cut -d' ' -f1)"
  printf '%s %s %s' "$ver" "$sha" "$exe"
}
BEFORE="$(identity)" || die_void "EXE_UNRESOLVED: cannot resolve the claude executable"
read -r VER_B SHA_B EXE_B <<<"$BEFORE"
[ "$VER_B" = "$WANT_VER" ] || die_void "PIN_VERSION_BEFORE: pinned $WANT_VER, found $VER_B"
[ "$SHA_B" = "$WANT_SHA" ] || die_void "PIN_SHA_BEFORE: executable sha256 differs from the pin"

# ---- 3. downstream gate: a receipt, not a filename ---------------------------
if [ "$ARM" != "production" ]; then
  python3 "$REPO/eval/probe_gate.py" check-receipt --arm "$ARM" \
      --worktree "$BASE/production" --results "$RESULTS" \
    || die_refused "no valid production PASS receipt under the current identity"
fi

# ---- 4. immutable inputs: compared, not recorded ----------------------------
python3 "$REPO/eval/probe_gate.py" check-inputs --arm "$ARM" --worktree "$WT" \
  || die_void "IMMUTABLE_INPUTS: the probe inputs do not match the registered lock"

case "$ARM" in
  production)   PROFILE="$REPO/eval/profiles/production.json" ;;
  x1-baseline)  PROFILE="$REPO/eval/profiles/x1-baseline.json" ;;
  x1-treatment) PROFILE="$REPO/eval/profiles/x1-treatment.json" ;;
esac

# ---- 6. isolation ------------------------------------------------------------
export HOME="$(mktemp -d)"
export CLAUDE_CONFIG_DIR="$(mktemp -d)"
export CLAUDE_EVAL_LOG_DIR="$(mktemp -d)"
export CLAUDE_EVAL_RUN_ID="$RUN"
export CLAUDE_CODE_DISABLE_AUTO_MEMORY=1
export DISABLE_AUTOUPDATER=1
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
SRC_LOG="$CLAUDE_EVAL_LOG_DIR/instructions-loaded-$RUN.jsonl"

{ echo "run_id=$RUN"; echo "arm=$ARM"
  echo "HOME=$HOME"; echo "CLAUDE_CONFIG_DIR=$CLAUDE_CONFIG_DIR"
  echo "CLAUDE_EVAL_LOG_DIR=$CLAUDE_EVAL_LOG_DIR"
  echo "CLAUDE_CODE_DISABLE_AUTO_MEMORY=1"; echo "DISABLE_AUTOUPDATER=1"
  echo "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"
  echo "auth_method=environment_oauth_token"; echo "auth_present=true"; } > "$OUT/env.txt"
{ echo "claude_version_before=$VER_B"; echo "claude_sha256_before=$SHA_B"
  echo "claude_resolved_before=$EXE_B"; } > "$OUT/execution-identity.txt"
python3 "$REPO/eval/probe_gate.py" check-inputs --arm "$ARM" --worktree "$WT" --json \
  > "$OUT/immutable-inputs.json" 2>&1
git -C "$WT" rev-parse HEAD     > "$OUT/probe-commit.txt"
git -C "$WT" status --porcelain > "$OUT/git-status.before"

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

# ---- 7. the probe, with the child and the watchdog both tracked -------------
say "running $ARM  (version $VER_B)"
START=$(python3 -c 'import time;print(time.time())')
( cd "$WT" && claude --print --model claude-opus-5 --effort high \
    --permission-mode dontAsk --setting-sources project \
    --tools Read --allowedTools Read \
    --max-budget-usd 2.00 --output-format stream-json --verbose \
    "$(cat "$OUT/prompt.txt")" ) > "$OUT/stream.jsonl" 2> "$OUT/stderr.txt" &
CPID=$!
WD_FLAG="$OUT/.watchdog-fired"
( sleep "$WALLCLOCK"; if kill -0 "$CPID" 2>/dev/null; then
    : > "$WD_FLAG"; kill -TERM "$CPID" 2>/dev/null; fi ) & WDPID=$!
wait "$CPID"; CHILD_EXIT=$?
kill "$WDPID" 2>/dev/null; wait "$WDPID" 2>/dev/null
END=$(python3 -c 'import time;print(time.time())')

WATCHDOG_FIRED=false; [ -e "$WD_FLAG" ] && WATCHDOG_FIRED=true
echo "$CHILD_EXIT" > "$OUT/child-exit-code.txt"
echo "$WATCHDOG_FIRED" > "$OUT/watchdog-fired.txt"
python3 -c "print(f'{$END-$START:.1f}')" > "$OUT/duration-seconds.txt"
say "child exit=$CHILD_EXIT  watchdog_fired=$WATCHDOG_FIRED"

# ---- 8. execution identity, AFTER -------------------------------------------
AFTER="$(identity)" || die_void "EXE_UNRESOLVED_AFTER: cannot resolve claude after the probe"
read -r VER_A SHA_A EXE_A <<<"$AFTER"
{ echo "claude_version_after=$VER_A"; echo "claude_sha256_after=$SHA_A"
  echo "claude_resolved_after=$EXE_A"; } >> "$OUT/execution-identity.txt"
[ "$VER_A" = "$WANT_VER" ] || die_void "PIN_VERSION_AFTER: pinned $WANT_VER, found $VER_A"
[ "$SHA_A" = "$WANT_SHA" ] || die_void "PIN_SHA_AFTER: the executable changed during the probe"

# ---- 9. settle the SOURCE log, then copy ------------------------------------
python3 "$REPO/eval/probe_settle.py" --log "$SRC_LOG" \
    --settle "$SETTLE" --ceiling "$CEILING" > "$OUT/settlement.txt" 2>&1
SETTLE_RC=$?
cat "$OUT/settlement.txt" | sed 's/^/  /'
[ $SETTLE_RC -eq 0 ] || die_void "SETTLEMENT: $(head -1 "$OUT/settlement.txt")"
cp "$SRC_LOG" "$OUT/instructions-loaded.jsonl"

git -C "$WT" status --porcelain > "$OUT/git-status.after"
diff -q "$OUT/git-status.before" "$OUT/git-status.after" >/dev/null \
  || die_void "WORKTREE_CHANGED: the probe worktree changed during the run"

# ---- 10. the execution contract ---------------------------------------------
python3 "$REPO/eval/probe_contract.py" --stream "$OUT/stream.jsonl" \
    --child-exit "$CHILD_EXIT" --watchdog-fired "$WATCHDOG_FIRED" \
    --worktree "$(cd "$WT" && pwd -P)" --json > "$OUT/execution-contract.json" 2>&1
CONTRACT_RC=$?
python3 -c "
import json,sys
d=json.load(open('$OUT/execution-contract.json'))
[print('  '+r) for r in d['reasons']]" 2>/dev/null || true
if [ $CONTRACT_RC -ne 0 ]; then
  python3 -c "
import json
d=json.load(open('$OUT/execution-contract.json'))
open('$OUT/VOID-REASONS.txt','a').write('\n'.join(d['reasons'])+'\n')" 2>/dev/null || true
  echo VOID > "$OUT/VERDICT.txt"
  say "VOID: the execution contract does not hold -- the probe is uninterpretable, not failing"
  exit $VOID
fi

# ---- 10b. REVALIDATE immutable inputs after the run -------------------------
# Everything checked before the probe could have changed during it: a profile
# edited, settings rewritten, a runtime module patched, the worktree moved, the
# treatment undone. Checking only up front would let a mid-run mutation reach a
# PASS and a receipt. Revalidation runs after the subprocess, the executable
# identity re-check, settlement and the execution contract -- and BEFORE any
# scoring or receipt.
python3 "$REPO/eval/probe_gate.py" check-inputs --arm "$ARM" --worktree "$WT" --json \
  > "$OUT/immutable-inputs-after.json" 2>&1
POST_RC=$?
if [ $POST_RC -ne 0 ]; then
  python3 -c "
import json
d=json.load(open('$OUT/immutable-inputs-after.json'))
open('$OUT/VOID-REASONS.txt','a').write('\n'.join('POST_RUN_'+r for r in d['reasons'])+'\n')" 2>/dev/null || true
  die_void "IMMUTABLE_INPUTS_AFTER: a registered input changed DURING the probe"
fi

# ---- 11. only now, score the rule-loading events ----------------------------
python3 "$REPO/scripts/check-instructions-loaded.py" --verify \
    --profile "$PROFILE" --log "$OUT/instructions-loaded.jsonl" \
    --worktree "$WT" --settle 1 --timeout 30 > "$OUT/verifier-output.txt" 2>&1
VRC=$?
echo "verifier exit=$VRC" >> "$OUT/verifier-output.txt"
cat "$OUT/verifier-output.txt"

case "$VRC" in
  0) echo PASS > "$OUT/VERDICT.txt"
     python3 "$REPO/eval/probe_gate.py" write-receipt --arm "$ARM" \
         --worktree "$WT" --out "$OUT"
     say "$ARM: PASS"; exit $PASS ;;
  3) die_void "VERIFIER_VOID: $(tail -2 "$OUT/verifier-output.txt" | head -1)" ;;
  *) echo FAIL > "$OUT/VERDICT.txt"
     say "$ARM: FAIL -- do NOT revise the profile to fit this. Preserve the log and report the observed set."
     exit $FAIL ;;
esac
