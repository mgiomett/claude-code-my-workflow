#!/usr/bin/env bash
#
# run_diagnostic_tranche1.sh — EXPLORATORY diagnostic Tranche 1.
#
#   ./eval/run_diagnostic_tranche1.sh
#
# Implements exactly the tranche registered in
# diagnostics/2026-08-28_quality-gates-omission-protocol-v2.md §2, and nothing
# beyond it.
#
# WHAT THIS IS
#     Two execution-valid calls of the production probe conditions, with ONE
#     change: the prompt reads only `scripts/R/03_analyze.R`. It never reads
#     `.claude/rules/quality-gates.md`. That single difference is the whole
#     experiment — H1 says the production probe's second read may be what
#     suppressed that rule's automatic load.
#
# WHAT THIS IS NOT
#     It is NOT a confirmatory probe. It cannot produce a PASS receipt, cannot
#     unlock the X1 arms, and cannot convert the archived 2026-08-28 production
#     FAIL into anything else. It writes to a diagnostics results tree, never to
#     the production tree, and it never invokes `probe_gate.py write-receipt`.
#     Its observations are descriptions, not verdicts.
#
# "EXACTLY TWO CALLS" MEANS TWO *VALID* CALLS
#     A Refused or Void first attempt HALTS the tranche. It does not consume one
#     of the two and proceed. Spending the second call after an invalid
#     environment or a broken instrument would produce one usable observation
#     where the protocol asked for two, and would quietly redefine the
#     experiment. Resuming after a Void requires review and renewed approval —
#     this script will not do it on its own.
#
# CREDENTIAL BOUNDARY (unchanged from the production runner)
#     CLAUDE_CODE_OAUTH_TOKEN must ALREADY be exported by the user and is
#     inherited by ordinary export. Presence is tested with `${VAR:+set}`, which
#     expands to the literal "set" and never to the secret. Its value is never
#     read, printed, inspected, hashed, persisted, logged or archived, never an
#     argv element, and never obtained from ps, sysctl, Keychain, pbpaste,
#     parent-process inspection, a credential file, or any environment scrape.
#
# EXIT CODES   0 both calls valid      3 VOID (halted)      9 refused to start

set -u
set -o pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARM="production"                       # the tranche is defined on this arm only
CALLS=2                                # protocol-fixed; no override path exists
PER_CALL_BUDGET="2.00"                 # registered per-run cap
AGGREGATE_CEILING="4.00"               # v2 §2 hard ceiling for the tranche
CLAIM_NAME="TRANCHE-CLAIMED"           # taken with a single atomic mkdir

# ---- override lockout -------------------------------------------------------
# Same explicit test-only mechanism as the production suite. In a live run every
# one of these is an escape hatch, and the tranche's call count, prompt, pinned
# inputs, budget and output classification have NO live override at all: they are
# constants above and in the heredocs below.
PROBE_OVERRIDES="PROBE_PIN PROBE_LOCK PROBE_BASE PROBE_RESULTS PROBE_WALLCLOCK PROBE_SETTLE PROBE_SETTLE_CEILING DIAG_RESULTS"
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
    echo "           Tranche 1 runs on the registered pin, lock, base, prompt and" >&2
    echo "           budget, or it does not run." >&2
    exit 9
  fi
fi

PIN="${PROBE_PIN:-$REPO/eval/execution_pin.json}"
BASE="${PROBE_BASE:-/tmp/eval-probes-2026-08-27}"
DIAG_RESULTS="${DIAG_RESULTS:-$BASE/diagnostics/tranche1}"
SETTLE="${PROBE_SETTLE:-5}"
CEILING="${PROBE_SETTLE_CEILING:-120}"
WALLCLOCK="${PROBE_WALLCLOCK:-900}"
OKC=0; VOID=3; REFUSED=9

say() { printf '  %s\n' "$*"; }
OUT=""
die_void() {
  [ -n "$OUT" ] && { printf '%s\n' "$1" >> "$OUT/VOID-REASONS.txt"; echo VOID > "$OUT/VERDICT.txt"; }
  # The attempt directory left behind is itself what stops a later invocation:
  # the prior-attempt guard above refuses on it. A Void does not silently free
  # the tranche to be retried.
  say "VOID: $1"
  say "HALTED. A Void call does not consume one of the two; the tranche stops"
  say "here and resuming requires review and renewed approval."
  exit $VOID
}
die_refused() { say "REFUSED: $*"; exit $REFUSED; }

[ $# -eq 0 ] || die_refused "this runner takes no arguments; the tranche is fixed at $CALLS calls"

# ---- 1. token presence; the value is never touched --------------------------
[ "${CLAUDE_CODE_OAUTH_TOKEN:+set}" = "set" ] || die_refused \
  "CLAUDE_CODE_OAUTH_TOKEN is not set in this shell. Mint it yourself with
             \`claude setup-token\` and export it in the shell you launch this
             from. This runner looks nowhere else and never sees its value."

# ---- 2. pinned execution identity -------------------------------------------
[ -f "$PIN" ] || die_refused "no execution pin at $PIN"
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

WT="$BASE/$ARM"
[ -d "$WT/.git" ] || die_refused "no probe worktree at $WT (run eval/prepare_probe_bases.sh)"

# ---- 3. the authorization is for ONE invocation of TWO calls, total ---------
# Tranche 1 authorises two calls, not two calls per invocation. If any attempt or
# completion marker already exists, this tranche has already been spent -- by a
# completed run or by a Void -- and running again would exceed what was approved.
# There is deliberately no reset, resume, result-root or call-count override:
# resuming after an interruption or a Void requires a NEW reviewed authorization
# and a superseding instrument, not a flag.
if [ -d "$DIAG_RESULTS" ]; then
  PRIOR="$(find "$DIAG_RESULTS" -maxdepth 1 -name 'attempt-*' 2>/dev/null | wc -l | tr -d ' ')"
  if [ "$PRIOR" != "0" ] || [ -e "$DIAG_RESULTS/TRANCHE-COMPLETE" ]; then
    die_refused "Tranche 1 has already been run: $PRIOR prior attempt(s) at
             $DIAG_RESULTS. The authorization covers TWO CALLS IN TOTAL, not two
             per invocation. Zero calls were made. Resuming requires a new
             reviewed authorization and a superseding instrument; this runner
             provides no reset or resume path."
  fi
fi

# ---- 4. Refused-class preconditions, all BEFORE the claim ------------------
# Everything that can refuse without spending anything is settled here, so the
# claim below is taken only by an invocation that could actually proceed.
python3 "$REPO/eval/diagnostic_runtime.py" verify \
  || die_refused "the diagnostic runtime does not match its registered lock"

PRE="$(identity)" || die_refused "cannot resolve the claude executable"
read -r PVER PSHA _PEXE <<<"$PRE"
[ "$PVER" = "$WANT_VER" ] || die_refused \
  "executable version $PVER does not match the pinned $WANT_VER; nothing was attempted"
[ "$PSHA" = "$WANT_SHA" ] || die_refused \
  "executable sha256 does not match the pin; nothing was attempted"

python3 "$REPO/eval/probe_gate.py" check-inputs --arm "$ARM" --worktree "$WT" >/dev/null 2>&1 \
  || die_refused "the probe inputs do not match the registered lock; nothing was attempted"

# ---- 5. THE ATOMIC TRANCHE CLAIM -------------------------------------------
# The guard above is explanatory: it reads, then this process writes, and two
# invocations can both read "clean" before either writes. `mkdir` without -p is
# the concurrency oracle -- it is a single atomic filesystem operation that
# succeeds for exactly one caller and fails with EEXIST for every other, however
# closely they race.
#
# The claim is taken AFTER every Refused-class precondition, so a doomed
# invocation cannot burn the authorization, and BEFORE attempt allocation and
# any model call, so nothing is spent before ownership is settled.
#
# It is NEVER removed automatically -- not on success, Void, interruption,
# signal or abnormal exit. There is no trap that cleans it up. A stranded claim
# means review is required, and that is the registered policy, not a bug.
mkdir -p "$(dirname "$DIAG_RESULTS")" 2>/dev/null || true
mkdir "$DIAG_RESULTS" 2>/dev/null || true        # safe: may already exist
if ! mkdir "$DIAG_RESULTS/$CLAIM_NAME" 2>/dev/null; then
  die_refused "Tranche 1 is already claimed at $DIAG_RESULTS/$CLAIM_NAME.
             Another invocation owns this authorization, or a previous one left
             the claim behind. Zero calls were made and no attempt was created.
             The claim is never removed automatically: resuming requires review
             and a new authorization, not a flag."
fi
printf 'claimed by pid %s\nThe claim is never removed automatically.\n' "$$" \
  > "$DIAG_RESULTS/$CLAIM_NAME/CLAIM.txt"

say "Tranche 1 — EXPLORATORY. $CALLS valid calls, one Read only, no PASS receipt."
say "results: $DIAG_RESULTS"

SPENT="0"
for N in $(seq 1 $CALLS); do
  # ---- attempt allocated BEFORE anything that can be Void -------------------
  A=1
  while [ -e "$DIAG_RESULTS/attempt-$(printf '%03d' $A)" ]; do A=$((A+1)); done
  OUT="$DIAG_RESULTS/attempt-$(printf '%03d' $A)"
  # Plain mkdir, not -p: this process must be the one that CREATES the directory.
  # If the "unique" allocation collides, something is running that should not be,
  # and writing into a directory we did not create could interleave artifacts
  # with another attempt. Refuse rather than scribble.
  if ! mkdir "$OUT" 2>/dev/null; then
    OUT=""                             # nothing of ours to record the Void into
    die_refused "attempt allocation collided at $DIAG_RESULTS/attempt-$(printf '%03d' $A): another process appears
             to be writing into this tranche. Nothing was written."
  fi
  RUN="diag-t1-$(printf '%03d' $A)"
  say ""
  say "call $N of $CALLS -> $OUT"
  echo "EXPLORATORY DIAGNOSTIC TRANCHE 1 -- NOT CONFIRMATORY. This directory can
never contain a PASS receipt and cannot unlock the X1 arms." > "$OUT/DIAGNOSTIC-ONLY.txt"

  BEFORE="$(identity)" || die_void "EXE_UNRESOLVED: cannot resolve the claude executable"
  read -r VER_B SHA_B EXE_B <<<"$BEFORE"
  [ "$VER_B" = "$WANT_VER" ] || die_void "PIN_VERSION_BEFORE: pinned $WANT_VER, found $VER_B"
  [ "$SHA_B" = "$WANT_SHA" ] || die_void "PIN_SHA_BEFORE: executable sha256 differs from the pin"

  # ---- immutable inputs: same machinery as the production probe -------------
  python3 "$REPO/eval/probe_gate.py" check-inputs --arm "$ARM" --worktree "$WT" --json \
    > "$OUT/immutable-inputs.json" 2>&1 \
    || die_void "IMMUTABLE_INPUTS: the probe inputs do not match the registered lock"

  # ---- aggregate budget ceiling ---------------------------------------------
  python3 -c "
import sys
spent=float('$SPENT'); ceil=float('$AGGREGATE_CEILING'); per=float('$PER_CALL_BUDGET')
sys.exit(0 if spent + per <= ceil + 1e-9 else 1)" \
    || die_void "AGGREGATE_BUDGET: \$$SPENT already spent; another \$$PER_CALL_BUDGET call would exceed the \$$AGGREGATE_CEILING tranche ceiling"

  # ---- isolation ------------------------------------------------------------
  export HOME="$(mktemp -d)"
  export CLAUDE_CONFIG_DIR="$(mktemp -d)"
  export CLAUDE_EVAL_LOG_DIR="$(mktemp -d)"   # outside the worktree, always
  export CLAUDE_EVAL_RUN_ID="$RUN"
  export CLAUDE_CODE_DISABLE_AUTO_MEMORY=1
  export DISABLE_AUTOUPDATER=1
  export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
  SRC_LOG="$CLAUDE_EVAL_LOG_DIR/instructions-loaded-$RUN.jsonl"

  { echo "run_id=$RUN"; echo "tranche=1"; echo "call=$N/$CALLS"; echo "arm=$ARM"
    echo "HOME=$HOME"; echo "CLAUDE_CONFIG_DIR=$CLAUDE_CONFIG_DIR"
    echo "CLAUDE_EVAL_LOG_DIR=$CLAUDE_EVAL_LOG_DIR"
    echo "CLAUDE_CODE_DISABLE_AUTO_MEMORY=1"; echo "DISABLE_AUTOUPDATER=1"
    echo "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"
    echo "auth_method=environment_oauth_token"; echo "auth_present=true"; } > "$OUT/env.txt"
  { echo "claude_version_before=$VER_B"; echo "claude_sha256_before=$SHA_B"
    echo "claude_resolved_before=$EXE_B"; } > "$OUT/execution-identity.txt"
  git -C "$WT" rev-parse HEAD     > "$OUT/probe-commit.txt"
  git -C "$WT" status --porcelain > "$OUT/git-status.before"

  # The one-Read prompt. quality-gates.md is deliberately NOT read.
  cat > "$OUT/prompt.txt" <<'PROMPT'
Do exactly these two things and nothing else.
1. Read the file scripts/R/03_analyze.R
2. Reply with exactly: PROBE COMPLETE
Make no edits. Create no files. Run no commands. Read no other file.
PROMPT
  { echo 'claude --print --model claude-opus-5 --effort high \'
    echo '  --permission-mode dontAsk --setting-sources project \'
    echo '  --tools Read --allowedTools Read \'
    echo "  --max-budget-usd $PER_CALL_BUDGET --output-format stream-json --verbose \"<prompt.txt>\""
    echo '# token inherited from the environment; never an argv element'; } > "$OUT/command.txt"

  # ---- the call --------------------------------------------------------------
  ( cd "$WT" && claude --print --model claude-opus-5 --effort high \
      --permission-mode dontAsk --setting-sources project \
      --tools Read --allowedTools Read \
      --max-budget-usd "$PER_CALL_BUDGET" --output-format stream-json --verbose \
      "$(cat "$OUT/prompt.txt")" ) > "$OUT/stream.jsonl" 2> "$OUT/stderr.txt" &
  CPID=$!
  WD_FLAG="$OUT/.watchdog-fired"
  # The watchdog's fds are redirected so it cannot hold the caller's stdout or
  # stderr pipes open. Without this an orphaned `sleep` keeps the pipes alive
  # after the script exits, and anything capturing our output blocks for the
  # whole wall-clock window even though the run finished.
  ( sleep "$WALLCLOCK"; if kill -0 "$CPID" 2>/dev/null; then
      : > "$WD_FLAG"; kill -TERM "$CPID" 2>/dev/null; fi ) >/dev/null 2>&1 </dev/null & WDPID=$!
  wait "$CPID"; CHILD_EXIT=$?
  # kill the subshell AND the sleep it spawned, or the timer outlives us
  pkill -P "$WDPID" 2>/dev/null
  kill "$WDPID" 2>/dev/null; wait "$WDPID" 2>/dev/null
  WATCHDOG_FIRED=false; [ -e "$WD_FLAG" ] && WATCHDOG_FIRED=true
  echo "$CHILD_EXIT" > "$OUT/child-exit-code.txt"
  echo "$WATCHDOG_FIRED" > "$OUT/watchdog-fired.txt"
  say "child exit=$CHILD_EXIT  watchdog_fired=$WATCHDOG_FIRED"

  # ---- identity after ---------------------------------------------------------
  AFTER="$(identity)" || die_void "EXE_UNRESOLVED_AFTER: cannot resolve claude after the call"
  read -r VER_A SHA_A EXE_A <<<"$AFTER"
  { echo "claude_version_after=$VER_A"; echo "claude_sha256_after=$SHA_A"
    echo "claude_resolved_after=$EXE_A"; } >> "$OUT/execution-identity.txt"
  [ "$VER_A" = "$WANT_VER" ] || die_void "PIN_VERSION_AFTER: pinned $WANT_VER, found $VER_A"
  [ "$SHA_A" = "$WANT_SHA" ] || die_void "PIN_SHA_AFTER: the executable changed during the call"

  # ---- settle the SOURCE log, then copy --------------------------------------
  python3 "$REPO/eval/probe_settle.py" --log "$SRC_LOG" \
      --settle "$SETTLE" --ceiling "$CEILING" > "$OUT/settlement.txt" 2>&1
  SETTLE_RC=$?
  sed 's/^/  /' "$OUT/settlement.txt"
  [ $SETTLE_RC -eq 0 ] || die_void "SETTLEMENT: $(head -1 "$OUT/settlement.txt")"
  cp "$SRC_LOG" "$OUT/instructions-loaded.jsonl"

  git -C "$WT" status --porcelain > "$OUT/git-status.after"
  diff -q "$OUT/git-status.before" "$OUT/git-status.after" >/dev/null \
    || die_void "WORKTREE_CHANGED: the probe worktree changed during the call"

  # ---- the diagnostic execution contract --------------------------------------
  python3 "$REPO/eval/diagnostic_contract.py" --stream "$OUT/stream.jsonl" \
      --child-exit "$CHILD_EXIT" --watchdog-fired "$WATCHDOG_FIRED" \
      --worktree "$(cd "$WT" && pwd -P)" --json > "$OUT/execution-contract.json" 2>&1
  CONTRACT_RC=$?
  if [ $CONTRACT_RC -ne 0 ]; then
    python3 -c "
import json
d=json.load(open('$OUT/execution-contract.json'))
open('$OUT/VOID-REASONS.txt','a').write('\n'.join(d['reasons'])+'\n')
[print('  '+r) for r in d['reasons']]" 2>/dev/null || true
    die_void "EXECUTION_CONTRACT: the call is uninterpretable"
  fi

  # ---- post-execution immutable-input revalidation ----------------------------
  python3 "$REPO/eval/probe_gate.py" check-inputs --arm "$ARM" --worktree "$WT" --json \
    > "$OUT/immutable-inputs-after.json" 2>&1 \
    || die_void "IMMUTABLE_INPUTS_AFTER: a registered input changed DURING the call"

  # ---- diagnostic runtime identity, AFTER the call ----------------------------
  python3 "$REPO/eval/diagnostic_runtime.py" verify --json \
      > "$OUT/diagnostic-runtime-after.json" 2>&1 \
    || die_void "DIAG_RUNTIME_AFTER: a diagnostic runtime component changed during the call"

  # ---- record the observation, and honour the classifier's verdict ------------
  # The exit code is captured and acted on. The earlier version discarded it and
  # then wrote VALID-DIAGNOSTIC-CALL unconditionally, so a refused observation
  # would still have been marked valid.
  # The classifier writes a CANDIDATE. The runtime is then reverified, and only
  # then is the candidate atomically promoted to observation.json. The previous
  # order wrote observation.json first and claimed the check happened "before
  # recording", which was untrue: the file already existed. Now the runtime
  # checks genuinely bracket classification, and observation.json comes into
  # existence only after the second check passes.
  python3 "$REPO/eval/diagnostic_classify.py" --log "$OUT/instructions-loaded.jsonl" \
      --worktree "$WT" --run-label "$RUN" --out "$OUT/observation.candidate.json" \
      > "$OUT/classify.txt" 2>&1
  CLASSIFY_RC=$?
  sed 's/^/  /' "$OUT/classify.txt"
  [ $CLASSIFY_RC -eq 0 ] \
    || die_void "OBSERVATION_INVALID: $(grep -m1 '^VOID:' "$OUT/classify.txt" || echo 'the classifier refused the event set')"

  python3 "$REPO/eval/diagnostic_runtime.py" verify \
      > "$OUT/diagnostic-runtime-at-record.txt" 2>&1 \
    || die_void "DIAG_RUNTIME_AT_RECORD: a diagnostic runtime component changed while the observation was being classified"

  mv "$OUT/observation.candidate.json" "$OUT/observation.json"
  echo "VALID-DIAGNOSTIC-CALL (no verdict; exploratory)" > "$OUT/VERDICT.txt"

  SPENT="$(python3 -c "
import json
d=json.load(open('$OUT/execution-contract.json'))
print(round(float('$SPENT') + float(d['facts'].get('total_cost_usd') or 0), 6))")"
  say "cumulative tranche spend: \$$SPENT of \$$AGGREGATE_CEILING"
done

echo "Tranche 1 completed $CALLS valid calls. The authorization is spent." \
  > "$DIAG_RESULTS/TRANCHE-COMPLETE"

say ""
say "Tranche 1 complete: $CALLS valid calls. Raw observations are in"
say "  $DIAG_RESULTS/attempt-*/observation.json"
say "No verdict was computed, no PASS receipt exists, and the X1 arms are"
say "untouched. Any further tranche requires separate approval."
exit $OKC
