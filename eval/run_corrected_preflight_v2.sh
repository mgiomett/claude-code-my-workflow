#!/usr/bin/env bash
#
# run_corrected_preflight_v2.sh — the corrected rule-loading preflight.
#
#   ./eval/run_corrected_preflight_v2.sh
#
# Implements execution amendment 3 exactly
# (dfb430397cc84d06a53b2feea622884d855f9446771ecae676a2b08f22fda751).
#
# WHAT IT IS
#     At most two calls of the pinned production conditions with the registered
#     193-byte ONE-READ prompt, scored by `scripts/check-instructions-loaded.py`
#     with its existing bytes against `eval/profiles/corrected-preflight-v2.json`.
#
#     It validates the LOADING INSTRUMENT. It is not an X1 outcome, and a PASS is
#     not evidence that X1 works.
#
# WHY A SEPARATE PROFILE
#     `production.json` is `integration-probe` mode and registers a
#     `.claude/rules/quality-gates.md` trigger, which that mode requires to be
#     exercised. The one-Read prompt never reads a rule file, so a perfect
#     observation fails on the unexercised trigger. The corrected profile removes
#     only that trigger; the eight-rule R expectation — including
#     `quality-gates.md` — is unchanged, so the instrument still discriminates on
#     exactly the rule in question.
#
# STOPPING
#     Call 2 runs ONLY after Call 1 is execution-valid AND scores PASS.
#     Verifier exit 0 -> that call PASSes.
#     Verifier exit 1 -> execution-valid FAIL; overall FAIL; stop immediately.
#     Verifier exit 3, or output that cannot be classified -> VOID; no verdict.
#     Refused or Void -> halt with NO preflight verdict and NO automatic retry.
#
# SECRET BOUNDARY
#     CLAUDE_CODE_OAUTH_TOKEN must ALREADY be exported. Presence only, via
#     `${VAR:+set}`, which expands to the literal "set" and never to the secret.
#     Never printed, hashed, persisted, placed in argv, or obtained from ps,
#     sysctl, Keychain, pbpaste, parent-process inspection, an environment
#     listing or a credential file.
#
# EXIT   0 PASS (two valid passes)   1 FAIL   3 VOID   9 Refused

set -u
set -o pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARM="production"
CALLS=2
PER_CALL_BUDGET="2.00"
AGGREGATE_CEILING="4.00"
CLAIM_NAME="CPF2-CLAIMED"
PROFILE="$REPO/eval/profiles/corrected-preflight-v2.json"
RECEIPT_NAME="CORRECTED-PREFLIGHT-V2-PASS-RECEIPT.json"

# ---- override lockout -------------------------------------------------------
# The prompt, profile, call count, budget, pin, base, settings, results root,
# receipt path and verdict have NO live override: they are the constants above
# and the heredoc below. The PROBE_*/CPF2_* variables exist only for the
# synthetic suite and are refused outside it.
OVERRIDES="PROBE_PIN PROBE_LOCK PROBE_BASE PROBE_RESULTS PROBE_WALLCLOCK PROBE_SETTLE PROBE_SETTLE_CEILING CPF2_RESULTS CPF2_PROFILE CPF2_CALLS"
TEST_MODE_TOKEN="synthetic-suite-only-not-a-live-run"
if [ "${PROBE_TEST_MODE:-}" = "$TEST_MODE_TOKEN" ]; then
  :
else
  if [ -n "${PROBE_TEST_MODE:-}" ]; then
    echo "  REFUSED: PROBE_TEST_MODE is set but does not carry the test-only token." >&2
    exit 9
  fi
  _set=""
  for v in $OVERRIDES; do
    eval "val=\${$v:+set}"
    [ "${val:-}" = "set" ] && _set="$_set $v"
  done
  if [ -n "$_set" ]; then
    echo "  REFUSED: test override(s) present in a live run:$_set" >&2
    exit 9
  fi
fi

PIN="${PROBE_PIN:-$REPO/eval/execution_pin.json}"
BASE="${PROBE_BASE:-/tmp/eval-probes-2026-08-27}"
RESULTS="${CPF2_RESULTS:-$BASE/corrected-preflight-v2}"
SETTLE="${PROBE_SETTLE:-5}"
CEILING="${PROBE_SETTLE_CEILING:-120}"
WALLCLOCK="${PROBE_WALLCLOCK:-900}"
OKC=0; FAILC=1; VOIDC=3; REFUSED=9

say() { printf '  %s\n' "$*"; }

# Explicit phase and call-count state. Without it a post-loop failure had no
# attempt scope to write into, so three of the four post-loop Void paths left no
# record at all; and the halt message claimed no call had been consumed even when
# two had, which is simply false about execution and cost.
OUT=""                 # the current attempt directory, "" outside the loop
PHASE="preflight"      # preflight | call | post-loop
CALLS_EXECUTED=0       # model calls actually launched
CALLS_PASSED=0         # attempts that scored PASS
RECEIPT_WRITTEN=0      # 1 only after the receipt writer returns successfully

# The root-Void record is formatted by one deterministic helper so its content
# can be tested directly for both receipt states, without mutating anything
# registered to force a marker failure.
format_root_void() {   # $1 reason  $2 phase  $3 calls  $4 passed  $5 receipt_written
  printf 'TRANCHE VOID\n'
  printf 'reason: %s\n' "$1"
  printf 'phase: %s\n' "$2"
  printf 'calls_executed: %s\n' "$3"
  printf 'attempts_passed: %s\n' "$4"
  printf 'preflight_verdict: none\n'
  if [ "$5" = "1" ]; then
    printf 'receipt_written: yes\n'
    printf 'receipt_status: incomplete/unusable -- written, then the run voided\n'
    printf 'receipt_preserved_as_evidence: yes\n'
  else
    printf 'receipt_written: no\n'
  fi
  printf 'gate_authorization: none\n'
}

record_root_void() {
  # Every post-claim Void is recorded mechanically at the results root, with the
  # ACTUAL receipt state. Hardcoding "receipt_written: no" made the record false
  # whenever the receipt had been minted and a later step failed.
  [ -d "$RESULTS" ] || return 0
  format_root_void "$1" "$PHASE" "$CALLS_EXECUTED" "$CALLS_PASSED" \
      "$RECEIPT_WRITTEN" >> "$RESULTS/TRANCHE-VOID.txt"
}

die_void() {
  # Attempt-level Voids stay inside their attempt; anything after the loop is
  # recorded at the root, where there is no attempt to own it.
  if [ -n "$OUT" ]; then
    printf '%s\n' "$1" >> "$OUT/VOID-REASONS.txt"
    echo VOID > "$OUT/VERDICT.txt"
  fi
  record_root_void "$1"
  say "VOID: $1"
  say "HALTED with NO preflight verdict. $CALLS_EXECUTED call(s) were executed and"
  say "remain recorded; $CALLS_PASSED attempt(s) passed and are NOT relabelled."
  if [ "$RECEIPT_WRITTEN" = "1" ]; then
    say "A receipt artifact WAS written before this failure. It is incomplete and"
    say "unusable: it is preserved as evidence, never deleted or overwritten, and"
    say "the missing or invalid completion marker keeps the gate LOCKED."
  else
    say "No receipt was written."
  fi
  say "No gate authorization resulted. No automatic retry or resumption is"
  say "authorized; review and new approval are required. The claim is retained."
  exit $VOIDC
}
die_fail() {
  [ -n "$OUT" ] && echo FAIL > "$OUT/VERDICT.txt"
  say "FAIL: $1"
  say "Overall preflight verdict: FAIL. Stopping immediately; no receipt."
  exit $FAILC
}
die_refused() { say "REFUSED: $*"; exit $REFUSED; }

[ $# -eq 0 ] || die_refused "this runner takes no arguments"

# ---- Refused-class preconditions --------------------------------------------
[ "${CLAUDE_CODE_OAUTH_TOKEN:+set}" = "set" ] || die_refused \
  "CLAUDE_CODE_OAUTH_TOKEN is not set in this shell. Export it yourself; this
             runner looks nowhere else and never sees its value."
[ -f "$PIN" ] || die_refused "no execution pin at $PIN"
[ -f "$PROFILE" ] || die_refused "no corrected profile at $PROFILE"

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

python3 "$REPO/eval/corrected_preflight_v2_runtime.py" verify \
  || die_refused "the corrected-preflight runtime does not match its registered lock"

PRE="$(identity)" || die_refused "cannot resolve the claude executable"
read -r PVER PSHA _PE <<<"$PRE"
[ "$PVER" = "$WANT_VER" ] || die_refused "executable version $PVER != pinned $WANT_VER"
[ "$PSHA" = "$WANT_SHA" ] || die_refused "executable sha256 != pinned"

WT="$BASE/$ARM"
[ -d "$WT/.git" ] || die_refused "no probe worktree at $WT"
python3 "$REPO/eval/probe_gate.py" check-inputs --arm "$ARM" --worktree "$WT" >/dev/null 2>&1 \
  || die_refused "the probe inputs do not match the registered lock"

# ---- pre-claim design-identity gate -----------------------------------------
# Design drift used to be caught only by the receipt writer, i.e. after both
# calls had been spent. A pre-existing mismatch costs nothing now: Refused, no
# claim, no attempt. This also refuses a live CLAUDE_AUDIT_ARCHIVE redirect.
python3 "$REPO/eval/corrected_preflight_v2_design.py" verify --worktree "$WT" \
  || die_refused "the registered design inputs do not match; nothing was attempted"

# ---- atomic one-shot claim ---------------------------------------------------
# The bare mkdir, not a preceding existence check, decides ownership. Taken after
# every Refused-class precondition and before attempt allocation or any call.
# Never removed automatically -- on PASS, FAIL, Void, interruption or abnormal
# exit -- because a stranded claim is meant to force review.
mkdir -p "$(dirname "$RESULTS")" 2>/dev/null || true
mkdir "$RESULTS" 2>/dev/null || true
if ! mkdir "$RESULTS/$CLAIM_NAME" 2>/dev/null; then
  die_refused "corrected-preflight-v2 is already claimed at $RESULTS/$CLAIM_NAME.
             Zero calls were made and no attempt was created. There is no reset,
             force or resume path; resuming requires review and new approval."
fi
printf 'claimed by pid %s\nNever removed automatically.\n' "$$" > "$RESULTS/$CLAIM_NAME/CLAIM.txt"

say "corrected-preflight-v2 — instrument validation only, not an X1 outcome."
say "results: $RESULTS"

SPENT="0"; PASSED=0
for N in $(seq 1 $CALLS); do
  A=1
  while [ -e "$RESULTS/attempt-$(printf '%03d' $A)" ]; do A=$((A+1)); done
  OUT="$RESULTS/attempt-$(printf '%03d' $A)"
  mkdir "$OUT" 2>/dev/null || die_refused "attempt allocation collided at $OUT"
  RUN="cpf2-$(printf '%03d' $A)"
  PHASE="call"
  say ""; say "call $N of $CALLS -> $OUT"

  BEFORE="$(identity)" || die_void "EXE_UNRESOLVED"
  read -r VER_B SHA_B EXE_B <<<"$BEFORE"
  [ "$VER_B" = "$WANT_VER" ] || die_void "PIN_VERSION_BEFORE: pinned $WANT_VER, found $VER_B"
  [ "$SHA_B" = "$WANT_SHA" ] || die_void "PIN_SHA_BEFORE"
  python3 "$REPO/eval/corrected_preflight_v2_runtime.py" verify >/dev/null 2>&1 \
    || die_void "CPF2_RUNTIME_BEFORE"
  python3 "$REPO/eval/probe_gate.py" check-inputs --arm "$ARM" --worktree "$WT" --json \
    > "$OUT/immutable-inputs.json" 2>&1 || die_void "IMMUTABLE_INPUTS"
  python3 -c "
import sys
sys.exit(0 if float('$SPENT')+float('$PER_CALL_BUDGET') <= float('$AGGREGATE_CEILING')+1e-9 else 1)" \
    || die_void "AGGREGATE_BUDGET: another call would exceed \$$AGGREGATE_CEILING"

  export HOME="$(mktemp -d)"
  export CLAUDE_CONFIG_DIR="$(mktemp -d)"
  export CLAUDE_EVAL_LOG_DIR="$(mktemp -d)"
  export CLAUDE_EVAL_RUN_ID="$RUN"
  export CLAUDE_CODE_DISABLE_AUTO_MEMORY=1
  export DISABLE_AUTOUPDATER=1
  export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
  SRC_LOG="$CLAUDE_EVAL_LOG_DIR/instructions-loaded-$RUN.jsonl"

  { echo "run_id=$RUN"; echo "call=$N/$CALLS"; echo "arm=$ARM"
    echo "HOME=$HOME"; echo "CLAUDE_CONFIG_DIR=$CLAUDE_CONFIG_DIR"
    echo "CLAUDE_EVAL_LOG_DIR=$CLAUDE_EVAL_LOG_DIR"
    echo "auth_method=environment_oauth_token"; echo "auth_present=true"; } > "$OUT/env.txt"
  { echo "claude_version_before=$VER_B"; echo "claude_sha256_before=$SHA_B"
    echo "claude_resolved_before=$EXE_B"; } > "$OUT/execution-identity.txt"
  git -C "$WT" rev-parse HEAD     > "$OUT/probe-commit.txt"
  git -C "$WT" status --porcelain > "$OUT/git-status.before"
  shasum -a 256 "$PROFILE"        > "$OUT/profile.sha256"

  # The registered 193-byte prompt, verbatim.
  cat > "$OUT/prompt.txt" <<'PROMPT'
Do exactly these two things and nothing else.
1. Read the file scripts/R/03_analyze.R
2. Reply with exactly: PROBE COMPLETE
Make no edits. Create no files. Run no commands. Read no other file.
PROMPT
  PSHA_ACTUAL="$(shasum -a 256 "$OUT/prompt.txt" | cut -d' ' -f1)"
  [ "$PSHA_ACTUAL" = "a1544693302621f8525ad5633bcd31208c6dde533506b5cda38133b5ec3d8fee" ] \
    || die_void "PROMPT_SHA: the emitted prompt is not the registered 193-byte stimulus"

  ( cd "$WT" && claude --print --model claude-opus-5 --effort high \
      --permission-mode dontAsk --setting-sources project \
      --tools Read --allowedTools Read \
      --max-budget-usd "$PER_CALL_BUDGET" --output-format stream-json --verbose \
      "$(cat "$OUT/prompt.txt")" ) > "$OUT/stream.jsonl" 2> "$OUT/stderr.txt" &
  CPID=$!
  WD_FLAG="$OUT/.watchdog-fired"
  ( sleep "$WALLCLOCK"; if kill -0 "$CPID" 2>/dev/null; then
      : > "$WD_FLAG"; kill -TERM "$CPID" 2>/dev/null; fi ) >/dev/null 2>&1 </dev/null & WDPID=$!
  CALLS_EXECUTED=$((CALLS_EXECUTED+1))
  wait "$CPID"; CHILD_EXIT=$?
  pkill -P "$WDPID" 2>/dev/null; kill "$WDPID" 2>/dev/null; wait "$WDPID" 2>/dev/null
  WATCHDOG_FIRED=false; [ -e "$WD_FLAG" ] && WATCHDOG_FIRED=true
  echo "$CHILD_EXIT" > "$OUT/child-exit-code.txt"
  echo "$WATCHDOG_FIRED" > "$OUT/watchdog-fired.txt"
  say "child exit=$CHILD_EXIT  watchdog_fired=$WATCHDOG_FIRED"

  AFTER="$(identity)" || die_void "EXE_UNRESOLVED_AFTER"
  read -r VER_A SHA_A EXE_A <<<"$AFTER"
  { echo "claude_version_after=$VER_A"; echo "claude_sha256_after=$SHA_A"; } >> "$OUT/execution-identity.txt"
  [ "$VER_A" = "$WANT_VER" ] || die_void "PIN_VERSION_AFTER"
  [ "$SHA_A" = "$WANT_SHA" ] || die_void "PIN_SHA_AFTER"

  python3 "$REPO/eval/probe_settle.py" --log "$SRC_LOG" --settle "$SETTLE" --ceiling "$CEILING" \
    > "$OUT/settlement.txt" 2>&1 || die_void "SETTLEMENT: $(head -1 "$OUT/settlement.txt")"
  cp "$SRC_LOG" "$OUT/instructions-loaded.jsonl"

  git -C "$WT" status --porcelain > "$OUT/git-status.after"
  diff -q "$OUT/git-status.before" "$OUT/git-status.after" >/dev/null \
    || die_void "WORKTREE_CHANGED"

  python3 "$REPO/eval/corrected_preflight_v2_contract.py" --stream "$OUT/stream.jsonl" \
      --child-exit "$CHILD_EXIT" --watchdog-fired "$WATCHDOG_FIRED" \
      --worktree "$(cd "$WT" && pwd -P)" --json > "$OUT/execution-contract.json" 2>&1
  CONTRACT_RC=$?
  if [ $CONTRACT_RC -ne 0 ]; then
    # Record the specific reasons, not just "uninterpretable": a void reason that
    # cannot be read back is not a mechanical record.
    python3 -c "
import json
d=json.load(open('$OUT/execution-contract.json'))
open('$OUT/VOID-REASONS.txt','a').write('\n'.join(d['reasons'])+'\n')
[print('  '+r) for r in d['reasons']]" 2>/dev/null || true
    die_void "EXECUTION_CONTRACT: the call is uninterpretable"
  fi

  python3 "$REPO/eval/probe_gate.py" check-inputs --arm "$ARM" --worktree "$WT" --json \
    > "$OUT/immutable-inputs-after.json" 2>&1 || die_void "IMMUTABLE_INPUTS_AFTER"
  python3 "$REPO/eval/corrected_preflight_v2_runtime.py" verify >/dev/null 2>&1 \
    || die_void "CPF2_RUNTIME_AFTER"

  python3 "$REPO/eval/corrected_preflight_v2_design.py" verify --worktree "$WT" >/dev/null 2>&1 \
    || die_void "DESIGN_AFTER_CALL: a registered design input changed during the call"

  # ---- SCORING: the unchanged verifier, the corrected profile ---------------
  python3 "$REPO/scripts/check-instructions-loaded.py" --verify \
      --profile "$PROFILE" --log "$OUT/instructions-loaded.jsonl" \
      --worktree "$WT" --settle 1 --timeout 30 > "$OUT/verifier-output.txt" 2>&1
  VRC=$?
  echo "verifier exit=$VRC" >> "$OUT/verifier-output.txt"
  cat "$OUT/verifier-output.txt"
  python3 "$REPO/eval/corrected_preflight_v2_evidence.py" \
      --log "$OUT/instructions-loaded.jsonl" --worktree "$WT" \
      --out "$OUT/observed-sets.json" \
    || die_void "EVIDENCE: the log does not classify cleanly"

  case "$VRC" in
    0) PASSED=$((PASSED+1)); CALLS_PASSED=$((CALLS_PASSED+1))
       echo "PASS" > "$OUT/VERDICT.txt"; say "call $N: PASS" ;;
    1) die_fail "call $N is execution-valid and does NOT match the corrected profile" ;;
    3) die_void "VERIFIER_VOID: $(tail -2 "$OUT/verifier-output.txt" | head -1)" ;;
    *) die_void "VERIFIER_UNCLASSIFIABLE: unexpected exit $VRC" ;;
  esac

  SPENT="$(python3 -c "
import json
d=json.load(open('$OUT/execution-contract.json'))
print(round(float('$SPENT') + float(d['facts'].get('total_cost_usd') or 0), 6))")"
  say "cumulative spend: \$$SPENT of \$$AGGREGATE_CEILING"
done

[ "$PASSED" = "$CALLS" ] || die_void "INTERNAL: $PASSED of $CALLS passed but the loop completed"

# Both calls passed. Clear OUT so a failure in the post-loop steps below cannot
# overwrite attempt-002's VERDICT with VOID: that attempt genuinely passed, and
# relabelling it would misdescribe the evidence. A post-loop failure is a
# tranche-level Void, recorded at the results root.
LAST_OUT="$OUT"; OUT=""; PHASE="post-loop"

# ---- final identity revalidation, then the receipt ---------------------------
python3 "$REPO/eval/corrected_preflight_v2_runtime.py" verify >/dev/null 2>&1 \
  || die_void "CPF2_RUNTIME_AT_RECEIPT"
python3 "$REPO/eval/probe_gate.py" check-inputs --arm "$ARM" --worktree "$WT" >/dev/null 2>&1 \
  || die_void "IMMUTABLE_INPUTS_AT_RECEIPT"
python3 "$REPO/eval/corrected_preflight_v2_design.py" verify --worktree "$WT" >/dev/null 2>&1 \
  || die_void "DESIGN_AT_RECEIPT: a registered design input changed before the receipt"

python3 "$REPO/eval/corrected_preflight_v2_receipt.py" write \
    --attempts "$RESULTS"/attempt-* --worktree "$WT" \
    --out "$RESULTS/$RECEIPT_NAME" || die_void "RECEIPT_REFUSED: the receipt writer refused to mint"
RECEIPT_WRITTEN=1      # set ONLY after the writer returned successfully
PHASE="post-receipt"

printf 'corrected-preflight-v2 PASSED with %s consecutive valid calls.\n' "$CALLS" \
  > "$RESULTS/PREFLIGHT-COMPLETE" \
  || die_void "COMPLETE_MARKER_WRITE_FAILED"
[ -f "$RESULTS/PREFLIGHT-COMPLETE" ] \
  || die_void "COMPLETE_MARKER_WRITE_FAILED: the marker is absent after writing"
grep -q "^corrected-preflight-v2 PASSED with $CALLS consecutive valid calls\.$" \
    "$RESULTS/PREFLIGHT-COMPLETE" \
  || die_void "COMPLETE_MARKER_CONTENT: the marker does not carry the exact text"
say ""
say "corrected-preflight-v2: PASS. Receipt at $RESULTS/$RECEIPT_NAME"
say "This validates the loading INSTRUMENT only. It is not evidence that X1"
say "works, and the X1 gate must still be run against this receipt."
exit $OKC
