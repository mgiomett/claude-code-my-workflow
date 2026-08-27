#!/usr/bin/env bash
# test_statusline.sh — contract tests for .claude/scripts/statusline.sh
#
# The status line reads `context_window.used_percentage` from the JSON Claude
# Code pipes it on stdin. The contract is: display the badge only for a finite
# real in [0, 100]. Anything else omits the badge rather than inventing,
# clamping, or crashing.
#
# Two traps these tests pin down:
#   * 0 is a REAL reading and must display. A naive `-gt 0` guard would hide it.
#   * bool is an int subclass in Python, so `true` must be rejected BEFORE the
#     numeric branch or it renders as "ctx 1%".
#
# Every case runs with a throwaway HOME and CLAUDE_CONFIG_DIR, and the suite
# asserts that nothing was written into either. The real ~/.claude is never
# read or touched.
#
#   bash scripts/test_statusline.sh

set -uo pipefail
SL="$(cd "$(dirname "$0")/.." && pwd)/.claude/scripts/statusline.sh"
pass=0; fail=0

run_case() {  # name, json, mode(has|hasnot), needle
  local name="$1" json="$2" mode="$3" needle="$4"
  local home cfg out rc
  home="$(mktemp -d)"; cfg="$(mktemp -d)"
  out="$(printf '%s' "$json" | env HOME="$home" CLAUDE_CONFIG_DIR="$cfg" \
        CLAUDE_PROJECT_DIR="$(cd "$(dirname "$SL")/../.." && pwd)" \
        bash "$SL" 2>/dev/null)"; rc=$?

  local ok=1 why=""
  [ $rc -eq 0 ] || { ok=0; why="exit $rc"; }
  case "$mode" in
    has)    [[ "$out" == *"$needle"* ]] || { ok=0; why="missing '$needle'"; } ;;
    hasnot) [[ "$out" != *"$needle"* ]] || { ok=0; why="unexpected '$needle'"; } ;;
  esac
  # No writes into the disposable HOME / CLAUDE_CONFIG_DIR.
  if [ -n "$(find "$home" "$cfg" -mindepth 1 2>/dev/null)" ]; then
    ok=0; why="${why:+$why; }wrote into temp HOME/CONFIG_DIR"
  fi
  rm -rf "$home" "$cfg"

  if [ $ok -eq 1 ]; then pass=$((pass+1)); printf '  PASS  %s\n' "$name"
  else fail=$((fail+1)); printf '  FAIL  %s  (%s)\n         output: %s\n' "$name" "$why" "$out"; fi
}

J() { printf '{"permission_mode":"default","model":{"display_name":"Opus 5"},"workspace":{"current_dir":"/tmp"},%s}' "$1"; }

echo "statusline contract tests"
echo

run_case "integer 37 displays"                "$(J '"context_window":{"used_percentage":37}')"        has    "ctx 37%"
run_case "float 37.8 floors to 37"            "$(J '"context_window":{"used_percentage":37.8}')"      has    "ctx 37%"
run_case "zero DISPLAYS (real reading)"       "$(J '"context_window":{"used_percentage":0}')"         has    "ctx 0%"
run_case "boundary 100 displays"              "$(J '"context_window":{"used_percentage":100}')"       has    "ctx 100%"
run_case "numeric string \"42\" displays"     "$(J '"context_window":{"used_percentage":"42"}')"      has    "ctx 42%"
run_case "null omits badge"                   "$(J '"context_window":{"used_percentage":null}')"      hasnot "ctx"
run_case "key absent omits badge"             "$(J '"context_window":{}')"                            hasnot "ctx"
run_case "context_window absent omits badge"  "$(J '"other":1')"                                      hasnot "ctx"
run_case "true is NOT 1% (bool rejected)"     "$(J '"context_window":{"used_percentage":true}')"      hasnot "ctx"
run_case "false rejected"                     "$(J '"context_window":{"used_percentage":false}')"     hasnot "ctx"
run_case "negative -5 rejected"               "$(J '"context_window":{"used_percentage":-5}')"        hasnot "ctx"
run_case "out of range 101 rejected"          "$(J '"context_window":{"used_percentage":101}')"       hasnot "ctx"
run_case "NaN rejected"                       "$(J '"context_window":{"used_percentage":NaN}')"       hasnot "ctx"
run_case "Infinity rejected"                  "$(J '"context_window":{"used_percentage":Infinity}')"  hasnot "ctx"
run_case "non-numeric string rejected"        "$(J '"context_window":{"used_percentage":"abc"}')"     hasnot "ctx"
run_case "list value rejected"                "$(J '"context_window":{"used_percentage":[1]}')"       hasnot "ctx"
run_case "object value rejected"              "$(J '"context_window":{"used_percentage":{"a":1}}')"   hasnot "ctx"
run_case "context_window as string rejected"  "$(J '"context_window":"nope"')"                        hasnot "ctx"
run_case "malformed JSON does not crash"      'not json at all'                                       hasnot "ctx"
run_case "empty stdin does not crash"         ''                                                      hasnot "ctx"
run_case "model still renders with pct"       "$(J '"context_window":{"used_percentage":55}')"        has    "Opus 5"

echo
echo "no reference to the retired byte-estimate file:"
if grep -q "context-pct.txt" "$SL"; then
  echo "  FAIL  statusline.sh still references context-pct.txt"; fail=$((fail+1))
else
  echo "  PASS  context-pct.txt absent from statusline.sh"; pass=$((pass+1))
fi

echo
echo "$pass passed, $fail failed"
[ $fail -eq 0 ] || exit 1
