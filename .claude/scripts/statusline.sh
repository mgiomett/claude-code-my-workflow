#!/usr/bin/env bash
# Claude Code status line: shows permission mode, model, and git branch.
#
# Claude Code pipes a JSON session snapshot to stdin. Relevant keys:
#   .model.display_name      e.g. "Opus <version>"
#   .permission_mode         e.g. "bypassPermissions" | "plan" | "acceptEdits" | "default"
#   .workspace.current_dir   absolute path of the cwd
#
# Design goal: always show permission mode so prompt-fatigue is diagnosable at a glance.

set -euo pipefail

INPUT="$(cat)"

# Parse all three fields in a single python3 invocation. Status line renders
# on every turn; avoid three forks when one suffices.
parsed="$(printf '%s' "$INPUT" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
except Exception:
    d = {}
print(d.get('permission_mode', '?'))
print((d.get('model') or {}).get('display_name', '?'))
print((d.get('workspace') or {}).get('current_dir', '.'))
# Context %: the harness's own figure. Contract = finite real in [0, 100].
# Anything else prints empty and the badge is omitted rather than inventing
# or clamping a number. bool is an int subclass, so it must be rejected first.
cw = d.get('context_window')
pct = cw.get('used_percentage') if isinstance(cw, dict) else None
out = ''
if isinstance(pct, bool):
    pass
elif isinstance(pct, (int, float)) or (isinstance(pct, str) and pct.strip()):
    try:
        v = float(pct)
    except (TypeError, ValueError):
        v = None
    if v is not None and v == v and v not in (float('inf'), float('-inf')) and 0 <= v <= 100:
        out = str(int(v))
print(out)
" 2>/dev/null || printf '?\n?\n\n\n')"

mode="$(printf '%s' "$parsed" | sed -n '1p')"
model="$(printf '%s' "$parsed" | sed -n '2p')"
cwd="$(printf '%s' "$parsed" | sed -n '3p')"
ctxpct="$(printf '%s' "$parsed" | sed -n '4p')"
[ -n "$mode" ] || mode="?"
[ -n "$model" ] || model="?"
[ -n "$cwd" ] && [ "$cwd" != "." ] || cwd="$(pwd)"

case "$mode" in
    bypassPermissions) mode_badge="[BYPASS]" ;;
    acceptEdits)       mode_badge="[AUTO-EDIT]" ;;
    plan)              mode_badge="[PLAN]" ;;
    default)           mode_badge="[PROMPT]" ;;
    *)                 mode_badge="[$mode]" ;;
esac

# Optional enrichment (branch, dirty count, plan status, context %).
# Wrapped in `set +e` so a probe failure can never blank the status line.
set +e
branch=""
dirty=""
if [ -d "$cwd/.git" ] || git -C "$cwd" rev-parse --git-dir >/dev/null 2>&1; then
    branch="$(git -C "$cwd" branch --show-current 2>/dev/null)"
    n="$(git -C "$cwd" status --porcelain 2>/dev/null | grep -c '.')"
    [ "${n:-0}" -gt 0 ] 2>/dev/null && dirty="±${n}"
fi

# Most-recent plan's status (DRAFT / APPROVED / COMPLETED).
plan_badge=""
latest_plan="$(ls -t "$cwd"/quality_reports/plans/*.md 2>/dev/null | head -1)"
if [ -n "$latest_plan" ]; then
    if   grep -qi 'COMPLETED' "$latest_plan" 2>/dev/null; then plan_badge="plan:done"
    elif grep -qi 'APPROVED'  "$latest_plan" 2>/dev/null; then plan_badge="plan:approved"
    elif grep -qi 'DRAFT'     "$latest_plan" 2>/dev/null; then plan_badge="plan:DRAFT"
    fi
fi

# Context % — read straight from the status-line JSON above. Claude Code
# computes `context_window.used_percentage` as
#   (input_tokens + cache_creation_input_tokens + cache_read_input_tokens)
#   / context_window_size
# It is null before the first API call and again after /compact until the next
# one, in which case $ctxpct is empty and the badge is simply omitted.
ctx=""
[ -n "$ctxpct" ] && ctx="ctx ${ctxpct}%"
set -e

line="$mode_badge  $model"
[ -n "$branch" ] && line="$line  @ $branch"
[ -n "$dirty" ] && line="$line $dirty"
[ -n "$plan_badge" ] && line="$line  $plan_badge"
[ -n "$ctx" ] && line="$line  $ctx"

printf '%s' "$line"
